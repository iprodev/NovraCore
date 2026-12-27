// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// wordGuard refuses what begins with "bad", in the first two pieces, and a port.
type wordGuard struct {
	port   uint16
	looked atomic.Int64
}

var errWord = errors.New("a bad word")

func (g *wordGuard) Reach(_ context.Context, _ string, dst transport.Address) error {
	if dst.Port() == g.port {
		return errWord
	}
	return nil
}

func (g *wordGuard) First(context.Context, string, transport.Address) func([]byte) (bool, error) {
	n := 0
	return func(p []byte) (bool, error) {
		g.looked.Add(1)
		if n++; strings.HasPrefix(string(p), "bad") {
			return false, errWord
		}
		return n < 2, nil
	}
}

// byProtocol sends what speaks QUIC nowhere, and has the first bytes read for that.
type byProtocol struct{ asked atomic.Pointer[string] }

func (r *byProtocol) Names() bool       { return false }
func (r *byProtocol) Protocols() bool   { return true }
func (r *byProtocol) Attrs(uint16) bool { return false }
func (r *byProtocol) Decide(_ context.Context, network string, _ transport.Address, seen Seen) (Outbound, error) {
	said := network + " " + seen.Protocol
	r.asked.Store(&said)
	if seen.Protocol == "quic" {
		return nil, errors.New("no QUIC")
	}
	return nil, nil
}
func (r *byProtocol) DecideQUIC(ctx context.Context, dst transport.Address, name string) (Outbound, func() func(), error) {
	out, err := r.Decide(ctx, "udp", dst, Seen{Name: name, Protocol: "quic"})
	return out, nil, err
}
func (r *byProtocol) ContinueQUIC(context.Context, transport.Address) (Outbound, func() func(), bool, error) {
	return nil, nil, false, nil
}

// tcpKeeper takes connections and keeps what comes over them.
func tcpKeeper(t *testing.T) (transport.Address, chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				b, _ := io.ReadAll(c)
				got <- string(b)
			}()
		}
	}()
	a, _ := transport.ParseAddress(ln.Addr().String())
	return a, got
}

// A guard sees what goes first, over plain and framed streams, with a router that reads
// first bytes and without one: what it refuses does not reach the far side, and what it
// does not is as without it.
func TestAGuardOfStreams(t *testing.T) {
	for name, route := range map[string]Router{"no router": nil, "a router": &byProtocol{}} {
		for _, framed := range []bool{false, true} {
			dst, got := tcpKeeper(t)
			s := &Server{Policy: Policy{AllowPrivate: true}, Route: route, Guard: &wordGuard{port: 9}}
			open := func() net.Conn {
				t.Helper()
				stream := serve(t, s)
				stream.SetDeadline(time.Now().Add(10 * time.Second))
				if !framed {
					if err := Connect(stream, dst); err != nil {
						t.Fatal(err)
					}
					return stream
				}
				if err := ConnectFramed(stream, dst); err != nil {
					t.Fatal(err)
				}
				return NewFramedConn(stream)
			}
			good := open()
			go func() {
				good.Write([]byte("good"))
				good.Write([]byte(" and"))
				good.Write([]byte("bad later"))
				good.Close()
			}()
			if s := <-got; s != "good andbad later" {
				t.Errorf("%s, framed %v: the far side got %q", name, framed, s)
			}
			bad := open()
			go bad.Write([]byte("bad first"))
			if _, err := bad.Read(make([]byte, 1)); err == nil || framed && !errors.Is(err, ErrBrokenOff) {
				t.Errorf("%s, framed %v: refused, and told %v", name, framed, err)
			}
			if s.Route == nil { // with a router it is not reached at all
				if s := <-got; s != "" {
					t.Errorf("%s, framed %v: the far side got %q of what was refused", name, framed, s)
				}
			}
			select {
			case s := <-got:
				t.Errorf("%s, framed %v: the far side was reached, and got %q", name, framed, s)
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
}

// What a guard says is not to be reached is refused before anything is sent.
func TestAGuardOfDestinations(t *testing.T) {
	dst, got := tcpKeeper(t)
	for name, ask := range map[string]func(io.ReadWriter, transport.Address) error{"tcp": Connect, "udp": Packet} {
		if err := ask(serve(t, &Server{Policy: Policy{AllowPrivate: true}, Guard: &wordGuard{port: dst.Port()}}), dst); transport.CodeOf(err) != transport.DialNotAllowed {
			t.Errorf("%s: %v, want not allowed", name, err)
		}
	}
	select {
	case <-got:
		t.Error("the destination was reached")
	case <-time.After(50 * time.Millisecond):
	}
}

// Datagrams: a flow that a guard refuses ends, and what it refused does not go out; the
// others go on. A router that goes by what is spoken is told what the first datagram is.
func TestAGuardOfDatagrams(t *testing.T) {
	quic := make([]byte, 1200)
	copy(quic, []byte{0xc3, 0, 0, 0, 1, 8})
	for name, route := range map[string]*byProtocol{"no router": nil, "a router": {}} {
		s := &Server{Policy: Policy{AllowPrivate: true}, Guard: &wordGuard{port: 9}}
		if route != nil {
			s.Route = route
		}
		echo := udpEcho(t)
		dst := transport.AddressFromAddrPort(echo.AddrPort())
		open := func() net.PacketConn {
			t.Helper()
			stream := serve(t, s)
			if err := Packet(stream, dst); err != nil {
				t.Fatal(err)
			}
			c := NewPacketConn(stream)
			c.SetDeadline(time.Now().Add(10 * time.Second))
			return c
		}
		buf := make([]byte, 2048)
		c := open()
		for _, d := range []string{"one", "two", "bad, the third"} {
			go c.WriteTo([]byte(d), nil)
			if n, _, err := c.ReadFrom(buf); err != nil || string(buf[:n]) != strings.ToUpper(d) {
				t.Errorf("%s: %q was answered %q, %v", name, d, buf[:n], err)
			}
		}
		if route != nil {
			if s := *route.asked.Load(); s != "udp " {
				t.Errorf("the router was asked about %q", s)
			}
		}
		c.Close()
		c = open()
		go c.WriteTo([]byte("bad first"), nil)
		if n, _, err := c.ReadFrom(buf); err == nil {
			t.Errorf("%s: a refused flow was answered %q", name, buf[:n])
		}
		if route != nil {
			c = open()
			c.SetDeadline(time.Now().Add(200 * time.Millisecond)) // it is not ended, but nothing comes
			go c.WriteTo(quic, nil)
			if n, _, err := c.ReadFrom(buf); err == nil {
				t.Errorf("QUIC, which the router refuses, was answered %d bytes", n)
			}
			if s := *route.asked.Load(); s != "udp quic" {
				t.Errorf("the router was asked about %q", s)
			}
		}
	}
}
