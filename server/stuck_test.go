// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// still is a network between a client and a way of the server's, over TCP and
// UDP: it passes everything on until it is told to stop. Then the connections
// there are take nothing more and bring nothing, and are not told so.
type still struct {
	addr    string
	stopped atomic.Bool
	over    chan struct{}

	mu      sync.Mutex
	clients map[string]bool // the ports the client used, as "tcp 1234"
}

func newStill(t *testing.T, target string) *still {
	t.Helper()
	port := freePort(t, true)
	s := &still{addr: fmt.Sprintf("127.0.0.1:%d", port), over: make(chan struct{}), clients: map[string]bool{}}
	ln, err := (&net.ListenConfig{Control: testpeer.SmallPieces}).Listen(context.Background(), "tcp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", s.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(s.over); ln.Close(); pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// What it holds of a client's bytes, unread, is little.
			c.(*net.TCPConn).SetReadBuffer(16 << 10)
			s.used("tcp", c.RemoteAddr())
			go s.pass(c, target)
		}
	}()
	go s.datagrams(pc, target)
	return s
}

func (s *still) used(network string, a net.Addr) {
	_, port, _ := net.SplitHostPort(a.String())
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[network+" "+port] = true
}

func (s *still) pass(c net.Conn, target string) {
	defer c.Close()
	d, err := net.Dial("tcp", target)
	if err != nil {
		return
	}
	defer d.Close()
	ended := make(chan struct{}, 2)
	go func() { <-s.over; c.Close(); d.Close() }()
	one := func(to, from net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			if s.stopped.Load() {
				<-s.over
			}
			n, err := from.Read(buf)
			if s.stopped.Load() {
				<-s.over
			}
			if _, werr := to.Write(buf[:n]); err != nil || werr != nil {
				ended <- struct{}{}
				return
			}
		}
	}
	go one(d, c)
	go one(c, d)
	<-ended
}

func (s *still) datagrams(pc net.PacketConn, target string) {
	to := map[string]net.Conn{}
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			for _, d := range to {
				d.Close()
			}
			return
		}
		if s.stopped.Load() {
			continue
		}
		d := to[from.String()]
		if d == nil {
			if d, err = net.Dial("udp", target); err != nil {
				continue
			}
			to[from.String()] = d
			s.used("udp", from)
			go func() {
				b := make([]byte, 64<<10)
				for {
					n, err := d.Read(b)
					if err != nil {
						return
					}
					if !s.stopped.Load() {
						pc.WriteTo(b[:n], from)
					}
				}
			}()
		}
		d.Write(buf[:n])
	}
}

// open are those of the client's sockets that are open still: Linux says so.
func (s *still) open(t *testing.T) []string {
	t.Helper()
	if runtime.GOOS != "linux" {
		return nil
	}
	_, own, _ := net.SplitHostPort(s.addr)
	portOf := func(at string) string {
		n, _ := strconv.ParseUint(at[strings.LastIndexByte(at, ':')+1:], 16, 16)
		return strconv.FormatUint(n, 10)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, network := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile("/proc/self/net/" + network)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 4 || !strings.Contains(f[1], ":") {
				continue
			}
			kind := strings.TrimSuffix(network, "6")
			name, to := kind+" "+portOf(f[1]), portOf(f[2])
			// Connected to it, or, over UDP, to nothing. Of TCP's, what is
			// neither ended nor ending: 01 is one that is up.
			if s.clients[name] && (to == own && (kind == "udp" || f[3] == "01") || to == "0" && kind == "udp") {
				out = append(out, name)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// stuckWays are the server's ways of every kind, by name, each through a still
// network of its own.
func stuckWays(t *testing.T) (map[string]config.Chain, map[string]*still) {
	t.Helper()
	site := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "the real site") }))
	_, siteCert := testCA(t, "www.target.test")
	site.TLS = &tls.Config{Certificates: []tls.Certificate{siteCert}}
	site.StartTLS()
	t.Cleanup(site.Close)
	local := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	reality, scrambled, sshd, direct := freePort(t, false), freePort(t, false), freePort(t, false), freePort(t, false)
	quic, webrtc, turned := freePort(t, true), freePort(t, true), freePort(t, true)
	relays := []string{fmt.Sprintf("turn:127.0.0.1:%d?transport=udp", turned), fmt.Sprintf("turn:127.0.0.1:%d?transport=tcp", turned)}
	const secret = "the-relays-shared-secret"
	ts, ws, x := cdnServer(t, "still.novra.test", func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundReality, Listen: local(reality), Address: local(reality), Target: strings.TrimPrefix(site.URL, "https://"), ServerNames: []string{"www.target.test"}},
			Inbound{Type: InboundScrambled, Listen: local(scrambled), Address: local(scrambled), Secret: "a-secret-to-scramble-with"},
			Inbound{Type: InboundSSH, Listen: local(sshd), Address: "127.0.0.1", User: "ops", Secret: "a-long-enough-secret"},
			Inbound{Type: InboundXHTTP, Listen: local(direct), Address: "127.0.0.1", Name: "direct.novra.test", Path: "/a-direct-secret"},
			Inbound{Type: InboundQUIC, Listen: local(quic), Address: local(quic), Name: "quic.novra.test"},
			Inbound{Type: InboundWebRTC, Listen: local(webrtc), Address: "127.0.0.1", User: "abcd", Secret: "aLongEnoughIcePassword24",
				Relays: []Relay{{URLs: relays[:1], Secret: secret}, {URLs: relays[1:], Secret: secret}}},
			Inbound{Type: InboundTURN, Listen: local(turned), Address: "127.0.0.1", Secret: secret, Peers: []string{"127.0.0.1"}},
		)
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	// A CDN that speaks HTTP/1.1 alone.
	ca1, cert1 := testCA(t, x.host)
	origin := &url.URL{Scheme: "http"}
	for _, in := range ts.File().Inbounds {
		if in.Type == InboundXHTTP && in.Host == x.host {
			origin.Host = in.Listen
		}
	}
	h1 := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(origin))
	h1.TLS = &tls.Config{Certificates: []tls.Certificate{cert1}}
	h1.StartTLS()
	t.Cleanup(h1.Close)

	chains, nets := map[string]config.Chain{}, map[string]*still{}
	through := func(name, target string, c config.Chain, change func(o map[string]any)) {
		s := newStill(t, target)
		chains[name], nets[name] = withOptions(t, c, func(o map[string]any) {
			o["server"] = s.addr
			if change != nil {
				change(o)
			}
		}), s
	}
	turns := 0
	for _, c := range p.Chains {
		var o struct{ Server, Host string }
		withOptions(t, c, func(m map[string]any) { o.Server, _ = m["server"].(string); o.Host, _ = m["host"].(string) })
		switch s := strings.TrimSuffix(strings.TrimPrefix(c.Stages(), "relay > "), " > direct"); s {
		case "tls:whole", "reality:whole", "scrambled", "ssh", "quic", "webrtc":
			through(s, o.Server, c, nil)
		case "cdn:whole":
			through(s, ws.addr, c, func(o map[string]any) { o["ca"] = string(ws.ca) })
		case "xhttp:whole":
			if o.Host == "" {
				through("xhttp, not through a CDN", o.Server, c, nil)
				through("xhttp, not through a CDN, in packets", o.Server, c, func(o map[string]any) { o["mode"] = "packet-up" })
				break
			}
			through(s, x.addr, c, func(o map[string]any) { o["ca"] = string(x.ca) })
			through(s+" over HTTP/1.1", strings.TrimPrefix(h1.URL, "https://"), c, func(o map[string]any) { o["ca"] = string(ca1) })
		case "xhttp:h3-stun", "xhttp:h3":
			through(s, x.addr, c, func(o map[string]any) { o["ca"] = string(x.ca) })
		case "webrtc:relay":
			over := []string{"udp", "tcp"}[turns]
			turns++
			s := newStill(t, local(turned))
			name := "webrtc:relay over " + over
			chains[name], nets[name] = withOptions(t, c, func(o map[string]any) {
				o["relays"].([]any)[0].(map[string]any)["urls"] = []string{"turn:" + s.addr + "?transport=" + over}
			}), s
		default:
			if c.OverDNS() {
				_, dns, _ := net.SplitHostPort(ts.File().Inbounds[1].Listen)
				n, _ := strconv.Atoi(dns)
				s := newStill(t, local(n))
				d := c
				d.Carrier.Options = []byte(strings.ReplaceAll(string(c.Carrier.Options), local(n), s.addr))
				chains["dns"], nets["dns"] = d, s
			}
		}
	}
	return chains, nets
}

// A connection that takes nothing more, whatever kind of way it is, an upload
// waiting on it: the chain is closed within a second, and its sockets are.
// Closing one must not wait for what is stuck on it, or an attempt to connect
// over it never ends, and nothing is tried after it. A few of them still take a
// little, as a relay's system does of what is sent again: those are given two
// seconds to take the goodbye.
func TestAStuckWayIsClosedAtOnce(t *testing.T) {
	chains, nets := stuckWays(t)
	names := make([]string, 0, len(chains))
	for n := range chains {
		names = append(names, n)
	}
	slices.Sort(names)
	if want := 16; len(names) != want {
		t.Fatalf("%d kinds of way, not %d: %q", len(names), want, names)
	}
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.Copy(io.Discard, r.Body) }))
	t.Cleanup(func() { sink.CloseClientConnections(); sink.Close() })
	var later atomic.Int32
	t.Cleanup(func() {
		if n := later.Load(); n > 4 {
			t.Errorf("%d of %d kinds of way took more than a second", n, len(names))
		}
	})
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c, s := chains[name], nets[name]
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, c)
			if err != nil {
				t.Fatal(err)
			}
			d, err := ch.Dialer()
			if err != nil {
				t.Fatal(err)
			}
			// Uploads under way, until their network stops: more than the
			// system holds of a connection's bytes, so that a write waits.
			dst, _ := transport.ParseAddress(strings.TrimPrefix(sink.URL, "http://"))
			var sent atomic.Int64
			var conns []net.Conn
			for range 8 {
				conn, err := d.DialStream(ctx, dst)
				if err != nil {
					t.Fatal(err)
				}
				conns = append(conns, conn)
			}
			for _, conn := range conns {
				go func() {
					fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: sink.test\r\nContent-Length: %d\r\n\r\n", int64(1)<<40)
					b := make([]byte, 32<<10)
					for {
						n, err := conn.Write(b)
						sent.Add(int64(n))
						if err != nil {
							return
						}
					}
				}()
			}
			for end := time.Now().Add(10 * time.Second); sent.Load() < 256<<10 && time.Now().Before(end); {
				time.Sleep(20 * time.Millisecond)
			}
			s.stopped.Store(true)
			for last, since := sent.Load(), time.Now(); time.Since(since) < 1500*time.Millisecond; time.Sleep(50 * time.Millisecond) {
				if now := sent.Load(); now != last {
					last, since = now, time.Now()
				}
			}
			began := time.Now()
			closed := make(chan struct{})
			go func() { ch.Close(); close(closed) }()
			took := time.Duration(0)
			select {
			case <-closed:
				took = time.Since(began)
			case <-time.After(12 * time.Second):
				t.Fatalf("after %d KB, not closed within 12 s; open still: %q", sent.Load()>>10, s.open(t))
			}
			open := s.open(t)
			for len(open) > 0 && time.Since(began) < 12*time.Second {
				time.Sleep(20 * time.Millisecond)
				open = s.open(t)
			}
			sockets := time.Since(began)
			t.Logf("after %d KB: closed in %v, its sockets in %v", sent.Load()>>10, took.Round(time.Millisecond), sockets.Round(time.Millisecond))
			if sockets > time.Second {
				later.Add(1)
			}
			if sockets > 2500*time.Millisecond {
				t.Errorf("closed in %v, its sockets in %v; open still: %q", took.Round(time.Millisecond), sockets.Round(time.Millisecond), open)
			}
		})
	}
}
