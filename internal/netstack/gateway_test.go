// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// recorder is a handler that echoes what it is sent, except to the
// destinations it was told to refuse, and remembers the flows it saw.
type recorder struct {
	mu      sync.Mutex
	streams []Flow
	flows   []Flow
	refused map[netip.AddrPort]bool
	ignored map[netip.AddrPort]bool
}

func (r *recorder) Stream(flow Flow, accept func() (net.Conn, error), refuse func()) {
	r.mu.Lock()
	r.streams = append(r.streams, flow)
	refused, ignored := r.refused[flow.Dst], r.ignored[flow.Dst]
	r.mu.Unlock()
	if ignored {
		return // deciding nothing refuses
	}
	if refused {
		refuse()
		return
	}
	conn, err := accept()
	if err != nil {
		return
	}
	defer conn.Close()
	io.Copy(conn, conn)
}

func (r *recorder) Refuses(flow Flow) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.refused[flow.Dst]
}

func (r *recorder) Datagrams(flow Flow, conn *Datagrams) {
	r.mu.Lock()
	r.flows = append(r.flows, flow)
	r.mu.Unlock()
	defer conn.Close()
	buf := make([]byte, 2000)
	for {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		conn.Write(append([]byte("re:"), buf[:n]...))
	}
}

// outlet is an Outlet that is a function.
type outlet func(p []byte) error

func (o outlet) WritePacket(p []byte) error { return o(p) }

const gatewayMTU = 1400

// behindGateway returns a host whose packets all go to a gateway with the
// handler given, as an application's go to a TUN device.
func behindGateway(t *testing.T, handler Handler) (*Stack, *Gateway) {
	t.Helper()
	return behind(t, handler, func(host *Stack) Outlet {
		return outlet(func(p []byte) error {
			if len(p) > gatewayMTU {
				t.Errorf("a packet of %d bytes over an MTU of %d", len(p), gatewayMTU)
			}
			host.WritePacket(p)
			return nil
		})
	})
}

// behind is behindGateway with the outlet the gateway's packets go to, made for
// the host they are for.
func behind(t *testing.T, handler Handler, out func(host *Stack) Outlet) (*Stack, *Gateway) {
	t.Helper()
	const mtu = gatewayMTU
	host, err := New([]netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd00:9::2")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	gateway, err := NewGateway(mtu, out(host), handler, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, mtu)
		for {
			n, err := host.ReadPacket(buf)
			if err != nil {
				return
			}
			gateway.WritePacket(buf[:n])
		}
	}()
	t.Cleanup(func() {
		host.Close()
		gateway.Close()
	})
	return host, gateway
}

// A connection of the gateway can be ended as failed, and the application
// is told: a reset, not an end. And it can be half closed, as TCP can.
func TestGatewayStreamsCanBeResetAndHalfClosed(t *testing.T) {
	handler := &ends{heard: make(chan string, 1)}
	host, _ := behindGateway(t, handler)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	conn, err := host.DialContext(ctx, "tcp", "198.51.100.7:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("fail"))
	got, err := io.ReadAll(conn)
	if string(got) != "part of it" || err == nil {
		t.Errorf("a connection aborted at the gateway came to the application as %q, %v", got, err)
	}
	conn.Close()

	conn, err = host.DialContext(ctx, "tcp", "198.51.100.7:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("finish"))
	got, err = io.ReadAll(conn)
	if string(got) != "finished first" || err != nil {
		t.Errorf("a connection the gateway's side finished: %q, %v", got, err)
	}
	conn.Write([]byte("and more"))
	conn.(interface{ CloseWrite() error }).CloseWrite()
	select {
	case heard := <-handler.heard:
		if heard != "and more" {
			t.Errorf("after finishing, the gateway's side heard %q", heard)
		}
	case <-time.After(10 * time.Second):
		t.Error("after finishing, the gateway's side heard nothing")
	}
}

// ends is a handler that fails a connection when it is asked to, and
// otherwise finishes its side first and listens on.
type ends struct{ heard chan string }

func (e *ends) Stream(_ Flow, accept func() (net.Conn, error), _ func()) {
	conn, err := accept()
	if err != nil {
		return
	}
	defer conn.Close()
	asked := make([]byte, 6)
	n, _ := conn.Read(asked)
	if string(asked[:n]) == "fail" {
		conn.Write([]byte("part of it"))
		time.Sleep(100 * time.Millisecond) // what was sent is in
		conn.(interface{ Abort() error }).Abort()
		return
	}
	conn.Write([]byte("finished first"))
	conn.(interface{ CloseWrite() error }).CloseWrite()
	rest, _ := io.ReadAll(conn)
	e.heard <- string(rest)
}

func (e *ends) Refuses(Flow) bool { return false }

func (e *ends) Datagrams(Flow, *Datagrams) {}

// A connection of the gateway says how much the application sent that was not read yet, and that
// the application closed it: with nothing that it did not read, or with a reset.
func TestWhatAnApplicationLeft(t *testing.T) {
	taken := make(takes, 1)
	host, _ := behindGateway(t, taken)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, reset := range []bool{false, true} {
		app, err := host.DialContext(ctx, "tcp", "198.51.100.7:443")
		if err != nil {
			t.Fatal(err)
		}
		conn := <-taken
		waits := func(want int, closed bool) {
			t.Helper()
			n, over := conn.Waits()
			wrong := func() bool { return over != closed || n != want && !reset }
			for deadline := time.Now().Add(5 * time.Second); wrong() && time.Now().Before(deadline); n, over = conn.Waits() {
				time.Sleep(time.Millisecond)
			}
			if wrong() {
				t.Errorf("%d bytes wait, over %v; want %d, %v (with a reset: %v)", n, over, want, closed, reset)
			}
		}
		waits(0, false)
		app.Write(make([]byte, 3000))
		waits(3000, false)
		io.ReadFull(conn, make([]byte, 1000))
		waits(2000, false)
		if reset {
			conn.Write([]byte("what it does not read"))
			time.Sleep(50 * time.Millisecond)
		}
		app.Close()
		waits(2000, true)
		conn.Close()
	}
}

// takes is a handler that takes the connections, and leaves what is done with them to who has
// them from it.
type takes chan interface {
	net.Conn
	Waits() (n int, over bool)
}

func (c takes) Stream(_ Flow, accept func() (net.Conn, error), _ func()) {
	if conn, err := accept(); err == nil {
		c <- conn.(interface {
			net.Conn
			Waits() (n int, over bool)
		})
	}
}

func (takes) Refuses(Flow) bool { return false }

func (takes) Datagrams(Flow, *Datagrams) {}

// A system gives an application a port for a connection that it may have had for another to the same
// destination a moment ago, where the far side ended that one first. The new one is answered at once.
func TestAPortIsFreeOnceItsConnectionIsOver(t *testing.T) {
	host, _ := behindGateway(t, greets{})
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for from, to := range map[string]string{"10.9.0.2:40000": "198.51.100.7:443", "[fd00:9::2]:40000": "[2001:db8::7]:443"} {
		local, _ := full(netip.MustParseAddrPort(from))
		remote, protocol := full(netip.MustParseAddrPort(to))
		for i := range 20 {
			within, cancel := context.WithTimeout(ctx, 2*time.Second)
			conn, err := gonet.DialTCPWithBind(within, host.stack, local, remote, protocol)
			cancel()
			if err != nil {
				t.Fatalf("connection %d from %s to %s: %v", i+1, from, to, err)
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			if got, err := io.ReadAll(conn); string(got) != "hello" || err != nil {
				t.Fatalf("connection %d from %s to %s: %q, %v", i+1, from, to, got, err)
			}
			conn.Close()
			time.Sleep(5 * time.Millisecond) // the end is on its way
		}
	}
}

// greets is a handler that says hello and ends the connection, before the application does.
type greets struct{}

func (greets) Stream(_ Flow, accept func() (net.Conn, error), _ func()) {
	conn, err := accept()
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte("hello"))
	conn.(interface{ CloseWrite() error }).CloseWrite()
	io.Copy(io.Discard, conn)
}

func (greets) Refuses(Flow) bool { return false }

func (greets) Datagrams(Flow, *Datagrams) {}

// Datagrams the handler refuses are answered as a host where nobody listens
// answers, with ICMP's port unreachable from the address they were sent to:
// the application hears of it at once, over IPv4 and IPv6, and they are
// handed to nobody.
func TestGatewayRefusesDatagrams(t *testing.T) {
	const mtu = 1400
	v4, v6 := netip.MustParseAddrPort("192.0.2.36:443"), netip.MustParseAddrPort("[2001:db8::36]:443")
	handler := &recorder{refused: map[netip.AddrPort]bool{v4: true, v6: true}}
	host, err := New([]netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("fd00:9::2")}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	answers := make(chan []byte, 8)
	gateway, err := NewGateway(mtu, outlet(func(p []byte) error {
		answers <- bytes.Clone(p)
		return nil
	}), handler, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, dst := range []netip.AddrPort{v4, v6} {
		conn, err := host.DialContext(ctx, "udp", dst.String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write([]byte("hello"))
		buf := make([]byte, mtu)
		n, err := host.ReadPacket(buf)
		if err != nil {
			t.Fatal(err)
		}
		gateway.WritePacket(buf[:n])
		select {
		case p := <-answers:
			var from netip.Addr
			var icmp []byte
			if dst.Addr().Is4() {
				from, icmp = netip.AddrFrom4([4]byte(p[12:16])), p[20:]
			} else {
				from, icmp = netip.AddrFrom16([16]byte(p[8:24])), p[40:]
			}
			want := [2]byte{3, 3}
			if dst.Addr().Is6() {
				want = [2]byte{1, 4}
			}
			if from != dst.Addr() || [2]byte(icmp) != want {
				t.Errorf("%s: answered from %s with ICMP %v", dst, from, icmp[:2])
			}
		case <-time.After(2 * time.Second):
			t.Errorf("%s: no answer", dst)
		}
	}
	if len(handler.flows) != 0 {
		t.Errorf("flows handed on: %v", handler.flows)
	}
}

// A gateway answers for every destination: what an application sends to
// any address comes to the handler, with where it was going.
func TestGatewayStreams(t *testing.T) {
	handler := &recorder{refused: map[netip.AddrPort]bool{netip.MustParseAddrPort("203.0.113.9:25"): true}, ignored: map[netip.AddrPort]bool{netip.MustParseAddrPort("203.0.113.9:26"): true}}
	host, gateway := behindGateway(t, handler)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, dst := range []string{"198.51.100.7:443", "[2001:db8::7]:8443", "10.9.0.1:80"} {
		conn, err := host.DialContext(ctx, "tcp", dst)
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		// More than the windows hold, both ways at once.
		sent := make([]byte, 300<<10)
		rand.Read(sent)
		go func() {
			conn.Write(sent)
		}()
		got := make([]byte, len(sent))
		conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, sent) {
			t.Fatalf("%s: the echo: %v", dst, err)
		}
		conn.Close()
	}
	handler.mu.Lock()
	if len(handler.streams) != 3 {
		t.Fatalf("streams seen: %v", handler.streams)
	}
	for i, want := range []string{"198.51.100.7:443", "[2001:db8::7]:8443", "10.9.0.1:80"} {
		flow := handler.streams[i]
		wantSrc := "10.9.0.2"
		if flow.Dst.Addr().Is6() {
			wantSrc = "fd00:9::2"
		}
		if flow.Dst.String() != want || flow.Src.Addr().String() != wantSrc || flow.Src.Port() == 0 {
			t.Errorf("stream %d: %+v, want one to %s from %s", i, flow, want, wantSrc)
		}
	}
	handler.mu.Unlock()

	// A connection the handler refuses, or does not decide, is reset:
	// the application is told at once, as by a host with nothing on
	// that port.
	for _, dst := range []string{"203.0.113.9:25", "203.0.113.9:26"} {
		start := time.Now()
		conn, err := host.DialContext(ctx, "tcp", dst)
		if err == nil {
			conn.Close()
			t.Fatalf("%s: connected", dst)
		}
		if time.Since(start) > 3*time.Second {
			t.Errorf("%s: refused only after %v: %v", dst, time.Since(start), err)
		}
	}

	// After Close nothing is carried.
	gateway.Close()
	gateway.WritePacket([]byte{0x45, 0, 0, 20})
	gateway.WritePackets([][]byte{{0x45, 0, 0, 20}, {}, nil})
	gateway.Close()
}

func TestGatewayDatagrams(t *testing.T) {
	handler := &recorder{}
	host, _ := behindGateway(t, handler)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	for _, dst := range []string{"198.51.100.7:53", "[2001:db8::7]:443"} {
		conn, err := host.DialContext(ctx, "udp", dst)
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		for _, text := range []string{"one", "two", "three"} {
			if _, err := conn.Write([]byte(text)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 100)
			n, err := conn.Read(buf)
			if err != nil || string(buf[:n]) != "re:"+text {
				t.Fatalf("%s: %q came back as %q: %v", dst, text, buf[:n], err)
			}
		}
		conn.Close()
	}
	// One flow for each socket, however many datagrams it sent.
	handler.mu.Lock()
	defer handler.mu.Unlock()
	if len(handler.flows) != 2 || handler.flows[0].Dst.String() != "198.51.100.7:53" || handler.flows[1].Dst.String() != "[2001:db8::7]:443" {
		t.Errorf("flows seen: %v", handler.flows)
	}
}
