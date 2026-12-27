// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// udpSocket is one of the process, as the system has it.
type udpSocket struct {
	name      string // of the system's: another socket is not of the same
	port      int
	connected bool
	// v4 and v6 are how it finds the size that fits (ip(7), ipv6(7)); v6 is -1 of one
	// for IPv4.
	v4, v6 int
}

// fragments reports whether the system sends what is too large for the line in
// fragments through it, in either family.
func (s udpSocket) fragments() bool {
	whole := []int{unix.IP_PMTUDISC_DO, unix.IP_PMTUDISC_PROBE}
	return !slices.Contains(whole, s.v4) || s.v6 != -1 && !slices.Contains(whole, s.v6)
}

// udpSockets returns every UDP socket the process has open, whoever opened it.
func udpSockets(t *testing.T) (all []udpSocket) {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip(err)
	}
	for _, e := range fds {
		fd, _ := strconv.Atoi(e.Name())
		name, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil || !strings.HasPrefix(name, "socket:") {
			continue
		}
		kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
		if err != nil || kind != unix.SOCK_DGRAM {
			continue
		}
		s := udpSocket{name: name, v6: -1}
		at, err := unix.Getsockname(fd)
		if err != nil {
			continue
		}
		switch at := at.(type) {
		case *unix.SockaddrInet4:
			s.port = at.Port
		case *unix.SockaddrInet6:
			s.port = at.Port
			if s.v6, err = unix.GetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER); err != nil {
				t.Fatal(err)
			}
		default:
			continue
		}
		if s.v4, err = unix.GetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MTU_DISCOVER); err != nil {
			t.Fatal(err)
		}
		_, err = unix.Getpeername(fd)
		s.connected = err == nil
		all = append(all, s)
	}
	return all
}

// With fragments switched off, no UDP socket that the server has can send one: those of
// its ways in, all of them, those of what its users send on, directly and through a
// proxy, and those of its relay's clients. It holds at once for those that are open, for
// those opened later, and for a server started so; and switched on again, they are as
// they were.
func TestNoSocketSendsFragments(t *testing.T) {
	var before []string
	for _, s := range udpSockets(t) {
		before = append(before, s.name)
	}
	streams, packets := &countingStreams{}, &countingPackets{}
	proxy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() {
		(&socks5.Server{Dialer: streams, PacketDialer: packets}).Serve(ctx, proxy)
		close(served)
	}()
	defer func() { cancel(); <-served }()
	echo := func() (*net.UDPConn, transport.Address) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go func() {
			b := make([]byte, 65535)
			for {
				n, from, err := c.ReadFrom(b)
				if err != nil {
					return
				}
				c.WriteTo(b[:n], from)
			}
		}()
		dst, _ := transport.ParseAddress(c.LocalAddr().String())
		return c, dst
	}
	direct, directAt := echo()
	proxied, proxiedAt := echo()

	const hops = 5
	hop := freeUDPRange(t, hops)
	relays := freeUDPRange(t, 16)
	h3, webrtc, turned := freePort(t, true), freePort(t, true), freePort(t, true)
	const secret = "the-relays-shared-secret"
	local := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	own := []int{hop, hop + 1, hop + 2, hop + 3, hop + 4, h3, webrtc, turned}
	ts := startServer(t, func(f *File) {
		_, dns, _ := net.SplitHostPort(f.Inbounds[1].Listen)
		n, _ := strconv.Atoi(dns)
		own = append(own, n)
		f.Routing = &Routing{
			Outbounds: []Outbound{{Tag: "proxy", Type: OutboundSOCKS5, Servers: []string{proxy.Addr().String()}}},
			Rules:     []router.Rule{{Port: []string{strconv.Itoa(int(proxiedAt.Port()))}, Outbound: "proxy"}},
		}
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundQUIC, Listen: local(hop), Address: local(hop), Name: "quic.novra.test", Ports: fmt.Sprintf("%d-%d", hop+1, hop+hops-1)},
			Inbound{Type: InboundXHTTP, Listen: local(h3), Address: local(h3), Name: "h3.novra.test", Path: "/h3-secret", HTTP3: true},
			Inbound{Type: InboundWebRTC, Listen: local(webrtc), Address: "127.0.0.1", User: "abcd", Secret: "aLongEnoughIcePassword24",
				Relays: []Relay{{URLs: []string{fmt.Sprintf("turn:127.0.0.1:%d?transport=tcp", turned)}, Secret: secret}}},
			Inbound{Type: InboundTURN, Listen: local(turned), Address: "127.0.0.1", Secret: secret, Peers: []string{"127.0.0.1"}, Ports: fmt.Sprintf("%d-%d", relays, relays+15)})
	})

	// The flows of a client that has no UDP socket itself: one of its own, one through
	// the proxy; and one that comes over TURN, over TCP, to the way over WebRTC.
	flows := func() (closeAll func()) {
		t.Helper()
		link, err := ts.UserLink("alice")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := config.DecodeLink(link)
		var chains []config.Chain
		for _, c := range p.Chains {
			if s := c.Stages(); strings.HasPrefix(s, "relay > tls") && len(chains) == 0 || strings.Contains(s, "webrtc:relay") {
				chains = append(chains, c)
			}
		}
		if len(chains) != 2 {
			t.Fatalf("%d ways without a UDP socket of the client", len(chains))
		}
		var closers []func() error
		for i, c := range chains {
			ch, err := build(t, c, 30*time.Second)
			if err != nil {
				t.Fatalf("%s: %v", c.Stages(), err)
			}
			closers = append(closers, ch.Close)
			datagrams, ok := ch.PacketDialer()
			if !ok {
				t.Fatal("the chain carries no datagrams")
			}
			for _, dst := range []transport.Address{directAt, proxiedAt} {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				pc, err := datagrams.DialPacket(ctx, dst)
				cancel()
				if err != nil {
					t.Fatalf("%s: %v", c.Stages(), err)
				}
				got, buf := 0, make([]byte, 2048)
				for range 10 {
					pc.WriteTo(make([]byte, 1200), nil)
					pc.SetReadDeadline(time.Now().Add(time.Second))
					if got, _, err = pc.ReadFrom(buf); err == nil {
						break
					}
				}
				if got != 1200 {
					t.Fatalf("way %d, to %v: %d bytes came back, %v", i, dst, got, err)
				}
				closers = append(closers, pc.Close)
			}
		}
		return func() {
			for _, c := range slices.Backward(closers) {
				c()
			}
		}
	}
	// look wants each of the server's sockets as said: those at its ways' ports, the
	// relay's, and those that are connected, each of a user's flow. The two that are then
	// left are where this test's proxy takes the datagrams of two flows in.
	look := func(when string, never bool) {
		t.Helper()
		var seen []int
		flows, proxys := 0, 0
		for _, s := range udpSockets(t) {
			relay := s.port >= relays && s.port < relays+16
			switch {
			case slices.Contains(before, s.name), s.port == direct.LocalAddr().(*net.UDPAddr).Port, s.port == proxied.LocalAddr().(*net.UDPAddr).Port, packets.has(s.port):
				continue
			case slices.Contains(own, s.port):
				seen = append(seen, s.port)
			case relay:
				seen = append(seen, 0)
			case s.connected:
				flows++
			default:
				proxys++
				continue
			}
			if never && s.fragments() {
				t.Errorf("%s: the socket at port %d sends fragments: IPv4 %d, IPv6 %d", when, s.port, s.v4, s.v6)
			}
			// HTTP/3's library has its own refuse what does not fit in any case.
			if !never && !s.fragments() && s.port != h3 {
				t.Errorf("%s: the socket at port %d sends none: IPv4 %d, IPv6 %d", when, s.port, s.v4, s.v6)
			}
		}
		slices.Sort(seen)
		want := append(slices.Clone(own), 0)
		slices.Sort(want)
		if !slices.Equal(slices.Compact(seen), want) || flows != 4 || proxys != 2 {
			t.Errorf("%s: sockets at %v, %d flows and %d others are open; want %v (0 is the relay's), 4 and 2", when, seen, flows, proxys, want)
		}
	}
	say := func() string {
		t.Helper()
		var u UDPFragmentation
		if _, err := ts.call("GET", "/api/udp-fragmentation", nil, &u); err != nil {
			t.Fatal(err)
		}
		return u.UDPFragmentation
	}
	set := func(to string) {
		t.Helper()
		var u UDPFragmentation
		if _, err := ts.call("PUT", "/api/udp-fragmentation", UDPFragmentation{to}, &u); err != nil || u.UDPFragmentation != to {
			t.Fatalf("%s: %+v, %v", to, u, err)
		}
		want := to
		if to == UDPFragmentsAllow {
			want = "" // what holds by itself is not in the file
		}
		if f, err := ReadFile(ts.path); err != nil || f.UDPFragmentation != want {
			t.Fatalf("the file: %v, %q", err, f.UDPFragmentation)
		}
	}

	if got := say(); got != UDPFragmentsAllow {
		t.Errorf("with nothing said: %q", got)
	}
	closeFlows := flows()
	look("with nothing said", false)
	set(UDPFragmentsNever)
	look("switched off, with flows open", true)
	closeFlows()
	closeFlows = flows()
	look("switched off, with flows opened since", true)
	set(UDPFragmentsAllow)
	look("switched on again", false)
	closeFlows()
	if code, err := ts.call("PUT", "/api/udp-fragmentation", UDPFragmentation{"sometimes"}, nil); code != http.StatusBadRequest {
		t.Errorf("a word of no meaning: %d, %v", code, err)
	}
	set(UDPFragmentsNever)
	ts.stop()
	ts = runServer(t, ts.path)
	if got := say(); got != UDPFragmentsNever {
		t.Errorf("a server started so: %q", got)
	}
	closeFlows = flows()
	look("a server started so", true)
	closeFlows()
}
