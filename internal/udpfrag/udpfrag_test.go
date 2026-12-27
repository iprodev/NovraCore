// SPDX-License-Identifier: AGPL-3.0-or-later

package udpfrag

import (
	"errors"
	"net"
	"runtime"
	"testing"
	"time"
)

func open(t *testing.T, network, address string) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenPacket(network, address)
	if err != nil {
		t.Skipf("%s %s: %v", network, address, err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.(*net.UDPConn)
}

// passes sends a datagram from a to b, and wants it there.
func passes(t *testing.T, a, b *net.UDPConn, size int) {
	t.Helper()
	to := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: b.LocalAddr().(*net.UDPAddr).Port}
	if _, err := a.WriteTo(make([]byte, size), to); err != nil {
		t.Fatalf("a datagram of %d bytes: %v", size, err)
	}
	b.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, _, err := b.ReadFrom(make([]byte, 65535)); err != nil || n != size {
		t.Fatalf("a datagram of %d bytes arrived as %d, %v", size, n, err)
	}
}

// What fits goes on as before, over IPv4 and over a socket for both.
func TestWhatFitsPasses(t *testing.T) {
	var s Sockets
	dual, four := open(t, "udp", ":0"), open(t, "udp4", "127.0.0.1:0")
	for _, c := range []*net.UDPConn{dual, four} {
		if err := s.Keep(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, never := range []bool{false, true, false, true} {
		if err := s.Never(never); errors.Is(err, ErrUnsupported) && never && !supported() {
			t.Skip("not on this system")
		} else if err != nil {
			t.Fatalf("never = %v: %v", never, err)
		}
		passes(t, dual, four, 1200)
		passes(t, four, dual, 1200)
	}
	later := open(t, "udp4", "127.0.0.1:0")
	if err := s.Keep(later); err != nil {
		t.Fatal(err)
	}
	passes(t, later, four, 1200)
}

// A nil *Sockets, as a server without the setting has, does nothing.
func TestNone(t *testing.T) {
	var s *Sockets
	if err := s.Keep(open(t, "udp", ":0")); err != nil {
		t.Fatal(err)
	}
	if err := s.Never(true); err != nil {
		t.Fatal(err)
	}
}

// Sockets that are closed, or that nobody holds any longer, are not kept.
func TestClosedAreDropped(t *testing.T) {
	var s Sockets
	stays := open(t, "udp4", "127.0.0.1:0")
	if err := s.Keep(stays); err != nil {
		t.Fatal(err)
	}
	for range 1000 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Keep(c); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	s.mu.Lock()
	n := len(s.open)
	s.mu.Unlock()
	if n > 200 {
		t.Fatalf("%d are kept of a thousand that were closed", n)
	}
	for range 10 {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		s.Keep(c)
	}
	runtime.GC()
	runtime.GC()
	if err := s.Never(true); err != nil && !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if !supported() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.open) != 1 || s.open[0].conn.Value() != stays {
		t.Fatalf("%d are kept, want the one that is open", len(s.open))
	}
}
