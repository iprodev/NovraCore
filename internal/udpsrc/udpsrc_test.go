// SPDX-License-Identifier: AGPL-3.0-or-later

package udpsrc

import (
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// second is another address of this machine than the one it sends from by itself: Linux has
// all of 127.0.0.0/8 for its own.
const second = "127.0.0.2"

func listen(t testing.TB, network, address string) *net.UDPConn {
	t.Helper()
	pc, err := net.ListenPacket(network, address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc.(*net.UDPConn)
}

// client is a socket that takes answers from the address it sends to alone, as an
// application's, or the NAT before one, does.
func client(t testing.TB, host string, of *net.UDPConn) *net.UDPConn {
	t.Helper()
	port := of.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(host), port)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func asks(t testing.TB, c *net.UDPConn, what string) string {
	t.Helper()
	if _, err := c.Write([]byte(what)); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 100)
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	n, err := c.Read(b)
	if err != nil {
		return ""
	}
	return string(b[:n])
}

// echo answers what pc is asked, half a moment later and in another order, as a server of
// several does.
func echo(pc net.PacketConn) {
	b := make([]byte, 100)
	for {
		n, from, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		said := string(b[:n])
		time.AfterFunc(20*time.Millisecond, func() { pc.WriteTo([]byte("to "+said), from) })
	}
}

func TestAnswersFromWhereItWasAsked(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("servers run on Linux")
	}
	for name, c := range map[string]struct {
		network, address string
		as               func(*net.UDPConn) net.PacketConn
		answers          bool // at the second address
	}{
		"as the system has it": {"udp", ":0", func(c *net.UDPConn) net.PacketConn { return c }, false},
		"IPv4 and IPv6":        {"udp", ":0", func(c *net.UDPConn) net.PacketConn { return New(c) }, true},
		"IPv4 alone":           {"udp4", ":0", func(c *net.UDPConn) net.PacketConn { return New(c) }, true},
		"remembered":           {"udp", ":0", func(c *net.UDPConn) net.PacketConn { return Remembering(New(c)) }, true},
		"on that address":      {"udp", second + ":0", func(c *net.UDPConn) net.PacketConn { return Remembering(New(c)) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			s := listen(t, c.network, c.address)
			go echo(c.as(s))
			other := client(t, second, s)
			for range 3 {
				if got := asks(t, other, "the second"); (got == "to the second") != c.answers {
					t.Fatalf("asked at the second address: %q", got)
				}
			}
			if c.address != ":0" {
				return
			}
			first := client(t, "127.0.0.1", s)
			for range 3 {
				if got := asks(t, first, "the first"); got != "to the first" {
					t.Fatalf("asked at the first address: %q", got)
				}
				if got := asks(t, other, "the second"); (got == "to the second") != c.answers {
					t.Fatalf("asked at the second address, after the first: %q", got)
				}
			}
		})
	}
}

// One peer that asks at two addresses in turn is answered from each: what it asked is known
// by the answer's address of an *Addr, whatever came after it.
func TestOneThatAsksAtTwoAddresses(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("servers run on Linux")
	}
	s := New(listen(t, "udp4", ":0"))
	port := s.LocalAddr().(*net.UDPAddr).Port
	c := listen(t, "udp4", "127.0.0.1:0")
	for _, host := range []string{"127.0.0.1", second, "127.0.0.3"} {
		c.WriteTo([]byte(host), &net.UDPAddr{IP: net.ParseIP(host), Port: port})
	}
	var from []net.Addr
	b := make([]byte, 100)
	for range 3 {
		s.SetReadDeadline(time.Now().Add(time.Second))
		n, a, err := s.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		if at := a.(*Addr).At.String(); at != string(b[:n]) {
			t.Errorf("one to %s came to %s", b[:n], at)
		}
		if p := Peer(a).(*net.UDPAddr); p.Port != c.LocalAddr().(*net.UDPAddr).Port || p.String() != a.String() {
			t.Errorf("%v is %v", a, p)
		}
		from = append(from, a)
	}
	for _, a := range from {
		s.WriteTo([]byte(a.(*Addr).At.String()), a)
	}
	for range 3 {
		c.SetReadDeadline(time.Now().Add(time.Second))
		n, a, err := c.ReadFrom(b)
		if err != nil {
			t.Fatal(err)
		}
		if a.(*net.UDPAddr).IP.String() != string(b[:n]) {
			t.Errorf("what was asked at %s is answered from %v", b[:n], a)
		}
	}
}

// An address the machine does not have any more is not sent from, and what is sent leaves all
// the same.
func TestAnAddressThatIsGone(t *testing.T) {
	s, c := New(listen(t, "udp4", ":0")), listen(t, "udp4", "127.0.0.1:0")
	to := c.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, at := range []netip.Addr{netip.MustParseAddr("192.0.2.7"), {}} {
		if n, err := s.WritePacket([]byte("hello"), to, at); n != 5 || err != nil {
			t.Errorf("from %v: %d, %v", at, n, err)
		}
		b := make([]byte, 100)
		c.SetReadDeadline(time.Now().Add(time.Second))
		if n, _, err := c.ReadFrom(b); err != nil || string(b[:n]) != "hello" {
			t.Errorf("from %v: %q came, %v", at, b[:n], err)
		}
	}
}

// packetsOf are n packets of size bytes each, but for a shorter last one, one after another:
// each says which it is.
func packetsOf(n, size, last int) []byte {
	b := make([]byte, 0, n*size)
	for i := range n {
		length := size
		if i == n-1 {
			length = last
		}
		b = append(append(b, byte(i)), make([]byte, length-1)...)
	}
	return b
}

// comes says that the packets of packetsOf came to c, each apart and in their order, from host.
func comes(t *testing.T, c *net.UDPConn, n, size, last int) {
	t.Helper()
	b := make([]byte, 4000)
	for i := range n {
		c.SetReadDeadline(time.Now().Add(time.Second))
		got, err := c.Read(b)
		if want := size; err != nil || got != want && i < n-1 || got != last && i == n-1 || b[0] != byte(i) {
			t.Fatalf("packet %d of %d: %d bytes, the %dth, %v", i, n, got, b[0], err)
		}
	}
	c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if got, err := c.Read(b); err == nil {
		t.Fatalf("%d bytes more came", got)
	}
}

// Many packets given to the system at once leave as they would one by one: each by itself,
// from the address that was asked. Where the system does not take them so, they go one by one.
func TestManyAtOnce(t *testing.T) {
	for _, network := range []string{"udp", "udp4"} {
		s := New(listen(t, network, ":0"))
		takes := s.TakesSegments()
		if runtime.GOOS == "linux" && !takes {
			t.Error("they go one by one")
		}
		for _, host := range []string{"127.0.0.1", second} {
			if runtime.GOOS != "linux" && host == second {
				continue
			}
			c := client(t, host, s.UDPConn)
			to, at := c.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddr(host)
			for _, atOnce := range []bool{takes, false} {
				s.cuts.Store(atOnce)
				for _, w := range []struct{ n, size, last int }{{1, 1200, 700}, {1, 1200, 1200}, {6, 1200, 1200}, {14, 1300, 20}, {2, 1252, 1}} {
					if err := s.WriteSegments(packetsOf(w.n, w.size, w.last), w.size, to, at); err != nil {
						t.Fatal(err)
					}
					comes(t, c, w.n, w.size, w.last)
				}
			}
		}
	}
	// From an address that is gone they leave from another.
	s, c := New(listen(t, "udp4", ":0")), listen(t, "udp4", "127.0.0.1:0")
	if err := s.WriteSegments(packetsOf(5, 1000, 10), 1000, c.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddr("192.0.2.7")); err != nil {
		t.Fatal(err)
	}
	comes(t, c, 5, 1000, 10)
	if runtime.GOOS == "linux" && !s.TakesSegments() {
		t.Error("and no more go at once after them")
	}
	s.Close()
	if err := s.WriteSegments(packetsOf(5, 1000, 10), 1000, c.LocalAddr().(*net.UDPAddr).AddrPort(), netip.Addr{}); err == nil {
		t.Error("they leave from a closed socket")
	}
}

func TestManyAtOnceTurnedOff(t *testing.T) {
	t.Setenv("QUIC_GO_DISABLE_GSO", "true")
	if New(listen(t, "udp4", ":0")).TakesSegments() {
		t.Error("they go at once")
	}
}

func TestLately(t *testing.T) {
	var l Lately[int]
	at := time.Unix(1e9, 0)
	p := func(i int) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, 1}), uint16(i))
	}
	if l.Get(p(1)) != 0 {
		t.Error("something is kept of one never heard of")
	}
	l.Put(p(1), 10, at)
	mapped := netip.AddrPortFrom(netip.AddrFrom16(p(1).Addr().As16()), 1)
	if l.Get(p(1)) != 10 || l.Get(mapped) != 10 {
		t.Errorf("%d and %d are kept", l.Get(p(1)), l.Get(mapped))
	}
	// Who goes on is not forgotten, however long; who does not is, after a while.
	l.Put(p(2), 20, at)
	for range 10 {
		at = at.Add(latelyFor - time.Minute)
		l.Put(p(1), 11, at)
		if l.Get(p(1)) != 11 {
			t.Fatal("one that goes on is forgotten")
		}
	}
	if l.Get(p(2)) != 0 {
		t.Error("one not heard of for an hour and a half is kept")
	}
	// However many there are, no more are kept than so many, and the last ones are.
	for i := range 5 * latelyMost {
		l.Put(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 1), i, at)
	}
	if n := len(l.now) + len(l.before); n > 2*latelyMost {
		t.Errorf("%d are kept", n)
	}
	last := 5*latelyMost - 1
	if got := l.Get(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, byte(last >> 16), byte(last >> 8), byte(last & 255)}), 1)); got != last {
		t.Errorf("of the last one %d is kept", got)
	}
}

func BenchmarkSend(b *testing.B) {
	c := listen(b, "udp", "127.0.0.1:0")
	go func() {
		p := make([]byte, 2000)
		for {
			if _, _, err := c.ReadFromUDPAddrPort(p); err != nil {
				return
			}
		}
	}()
	s, to, p := New(listen(b, "udp", ":0")), c.LocalAddr().(*net.UDPAddr).AddrPort(), make([]byte, 1300)
	for name, at := range map[string]netip.Addr{"as the system has it": {}, "from an address": netip.MustParseAddr(second)} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s.WritePacket(p, to, at)
			}
		})
	}
}

func BenchmarkSendMany(b *testing.B) {
	c := listen(b, "udp", "127.0.0.1:0")
	go func() {
		p := make([]byte, 2000)
		for {
			if _, _, err := c.ReadFromUDPAddrPort(p); err != nil {
				return
			}
		}
	}()
	s, to, p := New(listen(b, "udp", ":0")), c.LocalAddr().(*net.UDPAddr).AddrPort(), packetsOf(6, 1264, 1264)
	for name, at := range map[string]netip.Addr{"as the system has it": {}, "from an address": netip.MustParseAddr(second)} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				s.WriteSegments(p, 1264, to, at)
			}
		})
	}
}

func BenchmarkRead(b *testing.B) {
	for name, asks := range map[string]bool{"as the system has it": false, "with where it came to": true} {
		b.Run(name, func(b *testing.B) {
			s := New(listen(b, "udp", ":0"))
			s.asks = s.asks && asks
			c, p := client(b, "127.0.0.1", s.UDPConn), make([]byte, 1300)
			b.ReportAllocs()
			for b.Loop() {
				c.Write(p)
				if _, _, _, err := s.ReadPacket(p); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
