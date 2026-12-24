// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/wire"
)

// serverOf is a server's ports, each of which answers what comes but for
// those that quiet says are silent, by their place, and how many packets came
// to each.
type serverOf struct {
	ports []uint16
	mu    sync.Mutex
	quiet func(port int, from netip.AddrPort, n int) bool
	got   map[int]int
	from  map[netip.AddrPort]map[int]int // by the client's socket, then the port
	all   [][]byte
}

func newServerOf(t *testing.T, ports int, quiet func(port int, from netip.AddrPort, n int) bool) *serverOf {
	t.Helper()
	s := &serverOf{quiet: quiet, got: map[int]int{}, from: map[netip.AddrPort]map[int]int{}}
	for i := range ports {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		s.ports = append(s.ports, uint16(c.LocalAddr().(*net.UDPAddr).Port))
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFromUDPAddrPort(buf)
				if err != nil {
					return
				}
				s.mu.Lock()
				s.got[i]++
				if s.from[from] == nil {
					s.from[from] = map[int]int{}
				}
				s.from[from][i]++
				s.all = append(s.all, bytes.Clone(buf[:n]))
				silent := s.quiet != nil && s.quiet(i, from, s.from[from][i])
				s.mu.Unlock()
				if !silent {
					c.WriteToUDPAddrPort(append([]byte("re:"), buf[:n]...), from)
				}
			}
		}()
	}
	return s
}

func (s *serverOf) sockets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.from)
}

func (s *serverOf) hopper(t *testing.T, c HopperConfig) *Hopper {
	t.Helper()
	c.Addr, c.Ports = netip.MustParseAddr("127.0.0.1"), s.ports
	if c.Open == nil {
		c.Open = func() (*net.UDPConn, error) { return net.ListenUDP("udp4", nil) }
	}
	h, err := NewHopper(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// ask sends msg and waits for its answer, for a while.
func ask(h net.PacketConn, msg string) error {
	if _, err := h.WriteTo([]byte(msg), nil); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	h.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	for {
		n, _, err := h.ReadFrom(buf)
		if err != nil {
			return err
		}
		if string(buf[:n]) == "re:"+msg {
			return nil
		}
	}
}

// Where nothing was learned ports are left by time alone, each used once in a
// round, in an order of the connection's own; and after a round another
// socket is opened.
func TestPortsAreLeftByTime(t *testing.T) {
	s := newServerOf(t, 5, nil)
	h := s.hopper(t, HopperConfig{Every: time.Millisecond})
	var order []uint16
	var on *flow
	for i := range 200 {
		if err := ask(h, string(rune('a'+i%26))); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if f := h.on.Load(); f != on {
			on, order = f, append(order, h.Port())
		}
		time.Sleep(300 * time.Microsecond)
	}
	if len(order) < 11 {
		t.Fatalf("only %d ports", len(order))
	}
	for round := 0; (round+1)*5 <= len(order); round++ {
		r := slices.Clone(order[round*5 : (round+1)*5])
		slices.Sort(r)
		if len(slices.Compact(r)) != 5 {
			t.Errorf("round %d: %v", round, order[round*5:(round+1)*5])
		}
	}
	if n, want := s.sockets(), (len(order)+4)/5; n < want-1 || n > want+1 {
		t.Errorf("%d sockets for %d ports of 5", n, len(order))
	}
	// One of the ports is not left by time where it is the only one.
	one := newServerOf(t, 1, nil)
	h = one.hopper(t, HopperConfig{})
	for range 20 {
		if err := ask(h, "x"); err != nil {
			t.Fatal(err)
		}
	}
	if one.sockets() != 1 {
		t.Errorf("%d sockets to one port, nothing having been learned", one.sockets())
	}
}

// Learned after how many packets ports are stopped, each is left before, both
// ways and what goes first counted; to one port, over another socket each
// time; and what comes late on the socket before is still read.
func TestPortsAreLeftByPackets(t *testing.T) {
	s := newServerOf(t, 8, nil)
	l := NewLimits(Learned{After: 6, Known: 2, Stops: []Stop{{At: time.Now(), Packets: 20}}}, nil, nil)
	m := &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, First: FirstSTUN, Meter: m})
	for i := range 30 {
		if err := ask(h, string(rune('a'+i%26))); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
	}
	s.mu.Lock()
	for from, ports := range s.from {
		for i, n := range ports {
			// One that goes first and two asked, and the answers to them.
			if n > 3 {
				t.Errorf("port %d had %d packets from %v", i, n, from)
			}
		}
	}
	if len(s.got) != 8 {
		t.Errorf("%d ports", len(s.got))
	}
	s.mu.Unlock()
	if c, _ := m.Count(); c.Ports == nil || c.Ports.Moves < 8 || c.Ports.Stops != 0 {
		t.Errorf("told %+v", c.Ports)
	}

	one := newServerOf(t, 1, nil)
	h = one.hopper(t, HopperConfig{Limits: NewLimits(Learned{After: 6, Known: 2, Stops: []Stop{{At: time.Now(), Packets: 20}}}, nil, nil)})
	for i := range 30 {
		if err := ask(h, string(rune('a'+i%26))); err != nil {
			t.Fatalf("one port, packet %d: %v", i, err)
		}
	}
	if n := one.sockets(); n != 10 {
		t.Errorf("%d sockets for 30 questions and their answers, six to a socket", n)
	}
	// Late on the socket before.
	var before netip.AddrPort
	first := h.on.Load().sock
	before = first.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	for h.on.Load().sock == first {
		ask(h, "y")
	}
	late, _ := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), before.Port())))
	defer late.Close()
	late.Write([]byte("not the server's port"))
	h.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if n, _, err := h.ReadFrom(make([]byte, 100)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("read %d bytes from elsewhere, %v", n, err)
	}
}

// A port on which nothing comes any more is left for the next, and where that
// answers it was stopped: after how many packets is learned, and ports are
// left after a third as many from then on.
func TestAStoppedPortIsLearnedFrom(t *testing.T) {
	const most = 24 // packets from the client a port lets through
	s := newServerOf(t, 40, func(_ int, _ netip.AddrPort, n int) bool { return n > most })
	l, m := NewLimits(Learned{}, nil, nil), &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, Meter: m})
	silent, asked := 0, 0
	for ; asked < 330; asked++ {
		time.Sleep(7 * time.Millisecond) // no more than twenty ports a second
		if err := ask(h, string(rune('a'+asked%26))); err == nil {
			continue
		}
		silent++
		if q := time.Since(h.Quiet()); q < 200*time.Millisecond || q > time.Second {
			t.Errorf("nothing has come for %v", q)
		}
		h.Stopped()
		if h.InARow() != 1 {
			t.Errorf("%d in a row", h.InARow())
		}
		if err := ask(h, "again"); err != nil {
			t.Fatalf("the next port: %v", err)
		}
		if h.InARow() != 0 {
			t.Error("the next port answers, and counts as silent")
		}
	}
	// Once by surprise; again, ports having been left after twice as much, and
	// twice again, that one having been alone; then no more.
	if after, _ := l.now(); silent != 2 || after != 16 {
		t.Errorf("silent %d times, ports left after %d", silent, after)
	}
	if c, _ := m.Count(); c.Ports.Stops != silent || len(c.Ports.After) != silent || c.Ports.After[0] < 2*most || c.Ports.After[0] > 2*most+2 {
		t.Errorf("told %+v", c.Ports)
	}
}

// Nothing is learned where the next port is silent as well, the line
// stalling, nor where the port said to be stopped answers after all.
func TestAStallTeachesNothing(t *testing.T) {
	var mu sync.Mutex
	stalls := false
	s := newServerOf(t, 6, func(int, netip.AddrPort, int) bool { mu.Lock(); defer mu.Unlock(); return stalls })
	l, m := NewLimits(Learned{}, nil, nil), &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, Meter: m})
	for range 30 {
		if err := ask(h, "x"); err != nil {
			t.Fatal(err)
		}
	}
	set := func(v bool) { mu.Lock(); stalls = v; mu.Unlock() }
	set(true)
	for i := range 3 {
		if ask(h, "stalled") == nil {
			t.Fatal("an answer on a line that stands still")
		}
		h.Stopped()
		if h.InARow() != i+1 {
			t.Errorf("%d in a row, after %d", h.InARow(), i+1)
		}
	}
	set(false)
	if err := ask(h, "on"); err != nil || h.InARow() != 0 {
		t.Errorf("the line goes on: %v, %d in a row", err, h.InARow())
	}
	if after, within := l.now(); after != 0 || within != 0 || len(l.Learned().Stops) != 0 {
		t.Errorf("learned %+v of a stall", l.Learned())
	}

	// Slow, not stopped: the answer comes on the port before.
	for range 20 {
		ask(h, "x")
	}
	was := h.on.Load()
	h.Stopped()
	h.came(was.sock, netip.AddrPortFrom(h.ip, was.port))
	if err := ask(h, "next"); err != nil {
		t.Fatal(err)
	}
	if c, _ := m.Count(); len(l.Learned().Stops) != 0 || c.Ports.Stops != 0 || c.Ports.Moves != 4 {
		t.Errorf("learned %+v, told %+v, of a port that answered late", l.Learned(), c.Ports)
	}
}

// Closed, a Hopper neither reads nor writes any more, over one socket or
// several; and a deadline holds from before the second to after it.
func TestHopperCloses(t *testing.T) {
	for _, several := range []bool{false, true} {
		s := newServerOf(t, 2, nil)
		h := s.hopper(t, HopperConfig{Every: time.Millisecond})
		if !several {
			h.every = 0
		}
		for range 5 {
			ask(h, "x")
			time.Sleep(2 * time.Millisecond)
		}
		if h.many.Load() != several {
			t.Fatalf("several sockets: %v, want %v", h.many.Load(), several)
		}
		h.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
		for {
			if _, _, err := h.ReadFrom(make([]byte, 10)); err != nil {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Errorf("at the deadline: %v", err)
				}
				break
			}
		}
		h.SetReadDeadline(time.Time{})
		over := make(chan error, 1)
		go func() { _, _, err := h.ReadFrom(make([]byte, 10)); over <- err }()
		time.Sleep(20 * time.Millisecond)
		h.Close()
		select {
		case err := <-over:
			if err == nil {
				t.Error("read after closing")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("still reading, closed")
		}
		// What is written after opens no socket that nobody would close.
		h.every = time.Nanosecond
		for range 5 {
			if _, err := h.WriteTo([]byte("x"), nil); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("written after closing: %v", err)
			}
		}
	}
	// The second socket comes while the first is being read.
	s := newServerOf(t, 1, nil)
	h := s.hopper(t, HopperConfig{})
	got := make(chan string, 4)
	go func() {
		buf := make([]byte, 100)
		for {
			n, _, err := h.ReadFrom(buf)
			if err != nil {
				return
			}
			got <- string(buf[:n])
		}
	}()
	h.WriteTo([]byte("one"), nil)
	if g := <-got; g != "re:one" {
		t.Fatal(g)
	}
	h.Stopped()
	h.WriteTo([]byte("two"), nil)
	select {
	case g := <-got:
		if g != "re:two" {
			t.Error(g)
		}
	case <-time.After(2 * time.Second):
		t.Error("nothing read of the second socket")
	}
	if s.sockets() != 2 {
		t.Errorf("%d sockets", s.sockets())
	}
}

// A port is greeted once, before its first packet, over the next as well.
func TestEachPortIsGreeted(t *testing.T) {
	s := newServerOf(t, 1, nil)
	h := s.hopper(t, HopperConfig{First: FirstDNS})
	ask(h, "q1")
	ask(h, "q2")
	h.Stopped()
	ask(h, "q3")
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.all) != 5 || binary.BigEndian.Uint16(s.all[0][2:]) != 0x0120 || string(s.all[1]) != "q1" || string(s.all[2]) != "q2" ||
		binary.BigEndian.Uint16(s.all[3][2:]) != 0x0120 || string(s.all[4]) != "q3" {
		t.Errorf("sent %q", s.all)
	}
}
