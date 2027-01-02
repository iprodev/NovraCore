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
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/wire"
)

// serverOf is a server's ports, each of which answers what comes but for
// those that quiet says are silent: by how many packets came to each from one
// of the client's sockets, and whether the first of them was a call's.
type serverOf struct {
	ports []uint16
	mu    sync.Mutex
	quiet func(n int, call bool) bool
	// silent says it by the client's socket and the port instead.
	silent func(from netip.AddrPort, port int) bool
	got    map[int]int
	from   map[netip.AddrPort]map[int]int // by the client's socket, then the port
	call   map[netip.AddrPort]map[int]bool
	all    [][]byte
}

func newServerOf(t *testing.T, ports int, quiet func(n int, call bool) bool) *serverOf {
	t.Helper()
	s := &serverOf{quiet: quiet, got: map[int]int{}, from: map[netip.AddrPort]map[int]int{}, call: map[netip.AddrPort]map[int]bool{}}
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
					s.from[from], s.call[from] = map[int]int{}, map[int]bool{}
				}
				if s.from[from][i]++; s.from[from][i] == 1 {
					s.call[from][i] = stunmsg.Is(buf[:n])
				}
				s.all = append(s.all, bytes.Clone(buf[:n]))
				silent := s.quiet != nil && s.quiet(s.from[from][i], s.call[from][i]) || s.silent != nil && s.silent(from, i)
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

// begun counts the ports that began as a call does, and those that did not,
// each from each socket.
func (s *serverOf) begun() (calls, others int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ports := range s.call {
		for _, call := range ports {
			if call {
				calls++
			} else {
				others++
			}
		}
	}
	return calls, others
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
	known := Learned{After: 6, Known: 2, Stops: []Stop{{At: time.Now(), Packets: 20, Call: true}}}
	l := NewLimits(known, nil, nil)
	m := &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, First: FirstSTUN, Meter: m})
	for i := range 18 {
		if err := ask(h, string(rune('a'+i%26))); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
	}
	s.mu.Lock()
	for from, ports := range s.from {
		for i, n := range ports {
			// Two that go first and one asked, and the answers to them.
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
	h = one.hopper(t, HopperConfig{Limits: NewLimits(known, nil, nil)})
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

// A port is used for as long as is asked at the least, however few packets it was
// learned to let through; but not where nothing comes on it any more.
func TestAPortIsUsedForAWhile(t *testing.T) {
	const least = 300 * time.Millisecond
	one := newServerOf(t, 1, nil)
	h := one.hopper(t, HopperConfig{Least: least, Limits: NewLimits(Learned{After: 6, Known: 2, Stops: []Stop{{At: time.Now(), Packets: 20, Call: true}}}, nil, nil)})
	began := time.Now()
	for i := 0; one.sockets() < 3 && time.Since(began) < 10*least; i++ {
		if err := ask(h, string(rune('a'+i%26))); err != nil {
			t.Fatalf("packet %d: %v", i, err)
		}
		if n, within := one.sockets(), time.Since(began); n > 1+int(within/least) {
			t.Fatalf("%d sockets within %v", n, within)
		}
		time.Sleep(time.Millisecond)
	}
	if n := time.Since(began); n > 3*least {
		t.Errorf("the third socket after %v", n)
	}
	h.Stopped()
	if err := ask(h, "on another"); err != nil || one.sockets() != 4 {
		t.Errorf("once nothing comes: %d sockets, %v", one.sockets(), err)
	}
}

// lasts asks so many questions, going on to the next port each time nothing
// comes, and returns at which it was so.
func lasts(t *testing.T, h *Hopper, questions int) (silent []int) {
	t.Helper()
	for i := range questions {
		time.Sleep(7 * time.Millisecond) // no more than twenty ports a second
		if err := ask(h, string(rune('a'+i%26))); err == nil {
			continue
		}
		silent = append(silent, i)
		if q := time.Since(h.Quiet()); q < 200*time.Millisecond || q > time.Second {
			t.Errorf("nothing has come for %v", q)
		}
		for in := 1; ; in++ {
			h.Stopped()
			if h.InARow() != in {
				t.Errorf("%d in a row, want %d", h.InARow(), in)
			}
			if ask(h, "again") == nil {
				break
			}
			if in == 3 {
				t.Fatalf("question %d: none of three ports answers", i)
			}
		}
		if h.InARow() != 0 {
			t.Error("the next port answers, and counts as silent")
		}
	}
	return silent
}

// A port on which nothing comes any more is left for the next, which begins as
// a call does; and where that answers, the first was stopped, and each begins
// so from then on, for all the ways on the network. Where the network lets
// those through none is stopped again, nothing is counted, and each way keeps
// the one it is on.
func TestAfterAStoppedPortEachBeginsAsACall(t *testing.T) {
	const most = 24 // packets from the client
	s := newServerOf(t, 10, func(n int, call bool) bool { return !call && n > most })
	l, m := NewLimits(Learned{}, nil, nil), &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: 200 * time.Millisecond, Limits: l, Meter: m})
	other := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l})
	for range 5 {
		if err := ask(other, "x"); err != nil {
			t.Fatal(err)
		}
	}
	h.every = time.Hour
	if silent := lasts(t, h, 100); len(silent) != 1 {
		t.Errorf("silent at %d", silent)
	}
	h.every = 200 * time.Millisecond
	if silent := lasts(t, h, 100); len(silent) != 0 {
		t.Errorf("silent again at %d", silent)
	}
	if after, within := l.now(); l.calling() != callsGo || after != 0 || within != 0 {
		t.Errorf("learned %+v", l.Learned())
	}
	if c, _ := m.Count(); c.Ports.Stops != 1 || c.Ports.Calls != 1 || c.Ports.After[0] < 2*most || c.Ports.After[0] > 2*most+2 {
		t.Errorf("told %+v", c.Ports)
	}
	// The other way, on a port that began before that was known, leaves it.
	for range 100 {
		if err := ask(other, "y"); err != nil {
			t.Fatalf("the other way: %v", err)
		}
	}
	// And so does one made later.
	later := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, First: FirstDNS})
	for range 100 {
		if err := ask(later, "z"); err != nil {
			t.Fatalf("a way made later: %v", err)
		}
	}
	if calls, others := s.begun(); calls != 3 || others != 2 {
		t.Errorf("%d ports began as calls do, one for each of three ways; %d did not", calls, others)
	}
}

// Where the network stops one that begins as a call does as soon as others,
// none begins so any more, and each is left after a third of what one lets
// through.
func TestAStoppedPortIsLearnedFrom(t *testing.T) {
	const most = 24
	s := newServerOf(t, 40, func(n int, _ bool) bool { return n > most })
	l, m := NewLimits(Learned{}, nil, nil), &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, Meter: m})
	silent := lasts(t, h, 400)
	after, _ := l.now()
	if len(silent) != 2 || l.calling() != callsUseless || after != 16 {
		t.Errorf("silent at %d, ports left after %d; learned %+v", silent, after, l.Learned())
	}
	if c, _ := m.Count(); c.Ports.Stops != 2 || c.Ports.Calls != -1 || len(c.Ports.After) != 2 || c.Ports.After[0] < 2*most || c.Ports.After[0] > 2*most+2 {
		t.Errorf("told %+v", c.Ports)
	}
	// The one that was stopped, and the next, gone on to before that was known.
	if calls, others := s.begun(); calls != 2 || others < 20 {
		t.Errorf("%d ports began as calls do, %d did not", calls, others)
	}
	// A way made later, whose own that is, is told of it at once.
	m = &wire.Meter{}
	later := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, First: FirstSTUN, Meter: m})
	if err := ask(later, "x"); err != nil || later.on.Load().call {
		t.Errorf("%v; it began as a call does: %v", err, later.on.Load().call)
	}
	if c, _ := m.Count(); c.Ports == nil || c.Ports.Calls != -1 {
		t.Errorf("told %+v", c.Ports)
	}
}

// Where the network answers nothing that begins as a call does, the port after
// such a one does not: after the second time none does, and ports are counted.
func TestCallsThatAreNotAnswered(t *testing.T) {
	const most = 24
	s := newServerOf(t, 40, func(n int, call bool) bool { return call || n > most })
	l, m := NewLimits(Learned{}, nil, nil), &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, Meter: m})
	if silent := lasts(t, h, 200); len(silent) > 4 || l.calling() != callsUseless {
		t.Errorf("silent at %d; learned %+v", silent, l.Learned())
	}
	if after, _ := l.now(); after == 0 {
		t.Error("nothing is counted")
	}

	// Known from before that they help, a way made there waits for the first
	// answer callWaits and no longer.
	l = NewLimits(Learned{Calls: int(callsGo), Plain: 45, Judged: time.Now()}, nil, nil)
	h = s.hopper(t, HopperConfig{Every: time.Hour, Limits: l})
	if err := ask(h, "one"); err == nil || !h.on.Load().lent {
		t.Fatalf("%v; %+v", err, h.on.Load())
	}
	if h.WriteTo([]byte("two"), nil); !h.on.Load().lent {
		t.Error("the port was left at once")
	}
	h.on.Load().began.Add(-int64(callWaits))
	if err := ask(h, "three"); err != nil || h.on.Load().lent {
		t.Errorf("the next port: %v, %+v", err, h.on.Load())
	}
	if err := ask(h, "four"); err != nil || h.mutes != 1 {
		t.Errorf("and again on it: %v, %d", err, h.mutes)
	}
	// One that is answered pardons it.
	h.mutes = 1
	open := newServerOf(t, 2, nil)
	h = open.hopper(t, HopperConfig{Every: time.Hour, Limits: l})
	h.mutes = 1
	if err := ask(h, "x"); err != nil || h.mutes != 0 {
		t.Errorf("answered: %v, %d", err, h.mutes)
	}
}

// Nothing is learned where the next port is silent as well, the line
// stalling, nor where the port said to be stopped answers after all.
func TestAStallTeachesNothing(t *testing.T) {
	var mu sync.Mutex
	stalls := false
	s := newServerOf(t, 6, func(int, bool) bool { mu.Lock(); defer mu.Unlock(); return stalls })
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
	if c, _ := m.Count(); len(l.Learned().Stops) != 0 || l.calling() != callsUnknown || c.Ports.Stops != 0 || c.Ports.Moves != 4 || c.Ports.Calls != 0 {
		t.Errorf("learned %+v, told %+v, of a port that answered late", l.Learned(), c.Ports)
	}
}

// A port that the device slept through is silent for that: the connection goes on over the next,
// and nothing is learned, neither of what came on it nor of how it began. One that goes silent
// on a device that is awake teaches as ever, though it slept a moment before.
func TestAPortThatWasSleptThroughTeachesNothing(t *testing.T) {
	defer awake.Pretend(0)
	const most = 24
	s := newServerOf(t, 40, func(n int, _ bool) bool { return n > most })
	l, m := NewLimits(Learned{}, nil, nil), &wire.Meter{}
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, Meter: m})
	stopped := func(slept time.Duration) {
		t.Helper()
		for i := 0; ask(h, string(rune('a'+i))) == nil; i++ {
			if i > most {
				t.Fatal("answered after as many as the network lets through")
			}
		}
		awake.Pretend(slept)
		h.Stopped()
		if err := ask(h, "on the next"); err != nil {
			t.Fatal(err)
		}
	}
	stopped(100 * time.Second)
	if c, _ := m.Count(); len(l.Learned().Stops) != 0 || l.calling() != callsUnknown || c.Ports.Stops != 0 || c.Ports.Calls != 0 || c.Ports.Moves != 1 {
		t.Errorf("the device slept: learned %+v, told %+v", l.Learned(), c.Ports)
	}
	stopped(0)
	if c, _ := m.Count(); len(l.Learned().Stops) != 1 || c.Ports.Stops != 1 {
		t.Errorf("the device was awake: learned %+v, told %+v", l.Learned(), c.Ports)
	}

	// Nor that what begins as a call does is not answered: the next begins so too.
	mute := newServerOf(t, 4, func(_ int, call bool) bool { return call })
	for slept, mutes := range map[time.Duration]int{0: 1, 100 * time.Second: 0} {
		l = NewLimits(Learned{Calls: int(callsGo), Plain: 45, Judged: time.Now()}, nil, nil)
		h = mute.hopper(t, HopperConfig{Every: time.Hour, Limits: l})
		if err := ask(h, "one"); err == nil || !h.on.Load().lent {
			t.Fatalf("%v; %+v", err, h.on.Load())
		}
		awake.Pretend(slept)
		h.Stopped()
		if err := ask(h, "two"); h.mutes != mutes || h.on.Load().call != (mutes == 0) || (err == nil) != (mutes == 1) {
			t.Errorf("slept for %v: counted as not answered %d times, want %d; the next began as a call does: %v, %v", slept, h.mutes, mutes, h.on.Load().call, err)
		}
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

// Ports that begin with what was written for the network are counted from the first that
// was stopped, and none begins as a call does, where those of the other ways do. A way of
// its own has its own Limits: what stops its ports says nothing of the others'.
func TestPortsOfItsOwnAreCounted(t *testing.T) {
	const most = 24
	s := newServerOf(t, 40, func(n int, _ bool) bool { return n > most })
	kept := NewLimits(Learned{}, nil, nil).OwnFirst()
	l, m := NewLimits(kept.Learned(), nil, nil).OwnFirst(), &wire.Meter{}
	made := 0
	h := s.hopper(t, HopperConfig{Every: time.Hour, Limits: l, Meter: m, First: FirstOwn, Own: func() [][]byte {
		made++
		return [][]byte{[]byte("written")}
	}})
	silent := lasts(t, h, 400)
	after, _ := l.now()
	// One alone may have been chance: they are left later again, until the second.
	if len(silent) != 2 || l.calling() == callsGo || after != 16 {
		t.Errorf("silent at %d, ports left after %d; learned %+v", silent, after, l.Learned())
	}
	if calls, others := s.begun(); calls != 0 || others != made || others < 20 {
		t.Errorf("%d ports began as calls do, %d did not; what was written was made %d times", calls, others, made)
	}
	if c, _ := m.Count(); c.Ports.Stops != 2 || c.Ports.Calls != 0 {
		t.Errorf("told %+v", c.Ports)
	}
	// Those of a day ago are forgotten, and nothing is tried as a call then.
	stop := Stop{At: time.Now().Add(-learnedFor - time.Hour), Packets: 45}
	old := NewLimits(Learned{Stops: []Stop{stop}, Calls: int(callsUseless), After: 15}, nil, nil).OwnFirst()
	if n, _ := old.now(); n != 0 || old.first(FirstOwn) != FirstOwn {
		t.Errorf("after a day: %+v", old.Learned())
	}
}

// What goes first goes on each port before its first packet, and once more
// after a silence, as a call's does on another port: what was learned to, where
// something was.
func TestWhatGoesFirstOnEachPort(t *testing.T) {
	written := []string{"w1", "w2", "w3"}
	goes := []string{"w1", "w2", "w3", "q1", "q2", "w1", "w2", "w3", "q3", "w1", "w2", "w3", "q4"}
	for _, tc := range []struct {
		own     string
		l       *Limits
		want    []string
		sockets int
	}{
		// What was written for the network goes whatever is known of calls.
		{FirstOwn, nil, goes, 3},
		{FirstOwn, NewLimits(Learned{}, nil, nil), goes, 3},
		{FirstOwn, NewLimits(Learned{Calls: int(callsGo), Plain: 45, Judged: time.Now()}, nil, nil), goes, 3},
		{FirstOwn, NewLimits(Learned{}, nil, nil).OwnFirst(), goes, 3},
		{FirstDNS, nil, []string{"dns", "q1", "q2", "dns", "q3", "dns", "q4"}, 2},
		{"", nil, []string{"q1", "q2", "q3", "q4"}, 2},
		{"", NewLimits(Learned{}, nil, nil), []string{"q1", "q2", "q3", "stun", "stun", "q4"}, 2},
		{FirstSTUN, NewLimits(Learned{}, nil, nil), []string{"stun", "stun", "q1", "q2", "stun", "stun", "q3", "stun", "stun", "q4"}, 3},
		{FirstDNS, NewLimits(Learned{Calls: int(callsGo), Plain: 45, Judged: time.Now()}, nil, nil), []string{"stun", "stun", "q1", "q2", "stun", "stun", "q3", "stun", "stun", "q4"}, 3},
		{FirstSTUN, NewLimits(Learned{Calls: int(callsUseless), Judged: time.Now()}, nil, nil), []string{"q1", "q2", "q3", "q4"}, 2},
	} {
		s := newServerOf(t, 1, nil)
		c := HopperConfig{First: tc.own, Limits: tc.l}
		if tc.own == FirstOwn {
			c.Own = func() (out [][]byte) {
				for _, w := range written {
					out = append(out, []byte(w))
				}
				return out
			}
		}
		h := s.hopper(t, c)
		silence := func(d time.Duration) { h.on.Load().sent -= int64(d) }
		ask(h, "q1")
		silence(firstAgain - time.Second)
		ask(h, "q2")
		silence(firstAgain)
		ask(h, "q3")
		h.Stopped()
		ask(h, "q4")
		s.mu.Lock()
		var got []string
		for _, b := range s.all {
			switch {
			case stunmsg.Is(b):
				got = append(got, "stun")
			case len(b) > 4 && binary.BigEndian.Uint16(b[2:]) == 0x0120:
				got = append(got, "dns")
			default:
				got = append(got, string(b))
			}
		}
		s.mu.Unlock()
		if !slices.Equal(got, tc.want) || s.sockets() != tc.sockets {
			t.Errorf("own %q, %+v: sent %q over %d sockets, want %q over %d", tc.own, tc.l, got, s.sockets(), tc.want, tc.sockets)
		}
	}
}

// What Begin makes goes ahead of the first packet to each port, and before the next after a
// silence, on which the port is not left; and over a network that stops each after so many
// the ports are left before, one ahead of the others.
func TestABeginningOfItsOwn(t *testing.T) {
	type begun struct {
		port  int
		again bool
	}
	var mu sync.Mutex
	var made []begun
	begin := func(port int, again bool) [][]byte {
		mu.Lock()
		defer mu.Unlock()
		made = append(made, begun{port, again})
		return [][]byte{[]byte("b1"), []byte("b2")}
	}
	s := newServerOf(t, 1, nil)
	h := s.hopper(t, HopperConfig{Begin: begin, Limits: NewLimits(Learned{Calls: int(callsGo), Plain: 45, Judged: time.Now()}, nil, nil)})
	for _, silent := range []time.Duration{0, firstAgain - time.Second, firstAgain, 0} {
		h.on.Load().sent -= int64(silent)
		if err := ask(h, "q"); err != nil {
			t.Fatal(err)
		}
	}
	h.Stopped()
	ask(h, "q")
	s.mu.Lock()
	got := string(bytes.Join(s.all, []byte(" ")))
	s.mu.Unlock()
	if want := []begun{{0, false}, {0, true}, {1, false}}; got != "b1 b2 q q b1 b2 q q b1 b2 q" || !slices.Equal(made, want) || h.Ports() != 2 {
		t.Errorf("sent %q, for %v, over %d ports", got, made, h.Ports())
	}

	// Each port lets 24 packets through, both ways, those of the beginning with them, to
	// which this server says something too: one is stopped, and the one that goes ahead,
	// and the others are left after a third of that.
	const most = 24
	s = newServerOf(t, 1, func(n int, _ bool) bool { return 2*n > most })
	l := NewLimits(Learned{}, nil, nil).ManyTell().OwnFirst().OneAhead()
	h = s.hopper(t, HopperConfig{Begin: begin, Limits: l})
	silent := lasts(t, h, 300)
	after, _ := l.now()
	if after != most/3 || len(silent) != 2 {
		t.Errorf("silent at %d, ports left after %d; learned %+v", silent, after, l.Learned())
	}
}

// However many ports are gone on to in a while, no more than so many are open.
func TestSocketsOpenAtOnce(t *testing.T) {
	s := newServerOf(t, 1, nil)
	h := s.hopper(t, HopperConfig{Begin: func(int, bool) [][]byte { return nil }})
	for range 3 * socksMost {
		h.Stopped()
	}
	h.mu.Lock()
	n := len(h.socks)
	h.mu.Unlock()
	if n != socksMost {
		t.Errorf("%d are", n)
	}
	if err := ask(h, "still"); err != nil {
		t.Error(err)
	}
}

// From one moment on the network lets no flow begin, and those there are go on: a port that was
// answering when it was left is gone back to, nothing having gone on it meanwhile, and not left
// again for a while.
func TestAPortThatAnswersIsGoneBackTo(t *testing.T) {
	var closed atomic.Bool
	begun := map[netip.AddrPort]map[int]bool{} // the flows that began in time, by who counts
	s := newServerOf(t, 5, nil)
	silent := func(from netip.AddrPort, port int) bool {
		if begun[from] == nil {
			begun[from] = map[int]bool{}
		}
		if !closed.Load() {
			begun[from][port] = true
		}
		return !begun[from][port]
	}
	s.mu.Lock()
	s.silent = silent
	s.mu.Unlock()
	h := s.hopper(t, HopperConfig{Every: 150 * time.Millisecond})
	said := 0
	talk := func(for_ time.Duration) (answered, asked int) {
		for end := time.Now().Add(for_); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			asked++
			if ask(h, "a word") == nil {
				answered++
			} else {
				said++
				h.Stopped()
			}
		}
		return answered, asked
	}
	if answered, asked := talk(time.Second); answered != asked {
		t.Fatalf("%d of %d answered while every port does", answered, asked)
	}
	if h.Ports() < 4 {
		t.Fatalf("%d ports in a second", h.Ports())
	}
	closed.Store(true)
	ports := h.Ports()
	if answered, asked := talk(2 * time.Second); asked-answered > 1 || h.Ports() > ports+1 {
		t.Errorf("%d of %d answered once no flow could begin, over %d more ports: one lost, and one port, at the most", answered, asked, h.Ports()-ports)
	}
	if said != 1 || h.InARow() != 0 {
		t.Errorf("said to be stopped %d times, %d in a row at the end", said, h.InARow())
	}

	// Once its time is over the next is tried, and where that is silent too it is gone back to
	// again, for twice as long; and once one answers all is as it was.
	stays := func() time.Duration {
		h.mu.Lock()
		defer h.mu.Unlock()
		left := time.Until(h.stays)
		h.stays = time.Now()
		return left
	}
	first, on := stays(), h.Port()
	if answered, asked := talk(time.Second); asked-answered > 1 || h.Port() != on {
		t.Errorf("%d of %d answered once it was time for another port, and port %d in use, not %d", answered, asked, h.Port(), on)
	}
	if second := stays(); first < returnedKept-5*time.Second || second < 2*returnedKept-5*time.Second {
		t.Errorf("gone back to for %v, and for %v", first, second)
	}
	closed.Store(false)
	ports = h.Ports()
	if answered, asked := talk(time.Second); answered != asked || h.Ports() < ports+3 {
		t.Errorf("%d of %d answered, over %d ports, where every one does again", answered, asked, h.Ports()-ports)
	}
	if h.returns != 0 {
		t.Errorf("%d times in a row gone back, though another answered since", h.returns)
	}
}

// A port that had been silent for long when it was left is not gone back to; and one that was
// left while it answered is read for as long as it may be, over a socket that is left as well.
func TestWhatAPortIsGoneBackToFor(t *testing.T) {
	for _, silentFor := range []time.Duration{0, answeredLately} {
		s := newServerOf(t, 1, nil) // so each move is to another socket
		s.mu.Lock()
		s.silent = func(netip.AddrPort, int) bool { return len(s.from) > 1 } // the second's is silent
		s.mu.Unlock()
		h := s.hopper(t, HopperConfig{})
		if err := ask(h, "a word"); err != nil {
			t.Fatal(err)
		}
		was := h.on.Load()
		was.heard.Add(-int64(silentFor))
		was.began.Add(-int64(2 * silentFor))
		h.mu.Lock()
		h.moveLocked(false)
		h.mu.Unlock()
		time.Sleep(oldKept + 500*time.Millisecond)
		ask(h, "a word")
		h.Stopped()
		if back := h.on.Load() == was; back != (silentFor == 0) {
			t.Errorf("gone back to a port that said nothing for %v when it was left: %v", silentFor, back)
		}
		s.mu.Lock()
		s.silent = nil
		s.mu.Unlock()
		if err := ask(h, "a word"); err != nil {
			t.Errorf("after %v: %v", silentFor, err)
		}
	}
}
