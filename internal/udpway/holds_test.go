// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/wire"
)

// flowsTo is a network before a server of one port, which answers each packet: each of the
// client's sockets is a flow to it, and fate says what becomes of the n'th packet from the flow'th
// of them, both counted from 1.
type flowsTo struct {
	conn *net.UDPConn
	mu   sync.Mutex
	fate func(flow, n int) fate
	of   map[netip.AddrPort]int
	got  []int // packets of each
}

type fate int

const (
	passes fate = iota
	lost        // it does not get there
	mute        // it does, and the answer does not come back
)

func newFlowsTo(t *testing.T, fate func(flow, n int) fate) *flowsTo {
	t.Helper()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	s := &flowsTo{conn: c, fate: fate, of: map[netip.AddrPort]int{}}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			s.mu.Lock()
			i, ok := s.of[from]
			if !ok {
				i = len(s.got)
				s.of[from] = i
				s.got = append(s.got, 0)
			}
			s.got[i]++
			fate := s.fate(i+1, s.got[i])
			s.mu.Unlock()
			if fate == passes {
				c.WriteToUDPAddrPort(append([]byte("re:"), buf[:n]...), from)
			}
		}
	}()
	return s
}

func (s *flowsTo) set(fate func(flow, n int) fate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fate = fate
}

// packets is how many came on each flow so far.
func (s *flowsTo) packets() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.got...)
}

func (s *flowsTo) hopper(t *testing.T, c HopperConfig) *Hopper {
	t.Helper()
	at := s.conn.LocalAddr().(*net.UDPAddr)
	c.Addr, c.Ports, c.Holds = netip.MustParseAddr("127.0.0.1"), []uint16{uint16(at.Port)}, true
	c.Open = func() (*net.UDPConn, error) { return net.DialUDP("udp4", nil, at) }
	h, err := NewHopper(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

// asked is how a question every ten milliseconds fares: how many were asked and answered, and
// for how long at the most none was.
type asked struct {
	questions, answered int
	gap                 time.Duration
}

// questions asks for so long.
func questions(h *Hopper, for_ time.Duration) (a asked) {
	var got atomic.Int64
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	h.SetReadDeadline(time.Now().Add(for_ + 50*time.Millisecond))
	done := make(chan struct{})
	seen := map[string]bool{}
	gap := time.Duration(0)
	mine := fmt.Sprintf("re:%d ", last.Load())
	go func() {
		defer close(done)
		buf := make([]byte, 100)
		for {
			n, _, err := h.ReadFrom(buf)
			if err != nil {
				return
			}
			now := time.Now().UnixNano()
			gap = max(gap, time.Duration(now-last.Swap(now)))
			if q := string(buf[:n]); strings.HasPrefix(q, mine) && !seen[q] {
				seen[q] = true
				got.Add(1)
			}
		}
	}()
	for end := time.Now().Add(for_); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		a.questions++
		h.WriteTo([]byte(fmt.Sprintf("%s%d", mine[len("re:"):], a.questions)), nil)
	}
	<-done
	a.answered, a.gap = int(got.Load()), gap
	return a
}

// learnedToLeave is a network where ports are left after so long.
func learnedToLeave(within time.Duration) *Limits {
	return NewLimits(Learned{Within: within, Known: 2, Calls: int(callsUseless), Judged: time.Now()}, nil, nil)
}

// The port in use is held until the next has answered: three packets go to each that is tried, 0.6 s
// is waited for it, and nothing that is asked meanwhile goes unanswered.
func TestThePortInUseIsHeldUntilTheNextAnswers(t *testing.T) {
	// The second flow and the third are dead: one gets there, and its answers do not.
	s := newFlowsTo(t, func(flow, n int) fate {
		switch flow {
		case 2:
			return lost
		case 3:
			return mute
		}
		return passes
	})
	m, l := &wire.Meter{}, learnedToLeave(time.Second)
	h := s.hopper(t, HopperConfig{Limits: l, Meter: m})
	// After half a second, as it may take a while, one is tried, and two more each 0.6 s later. The
	// last answers, and is tried for no more than that; and then it is used for as long as the first.
	for _, to := range []struct {
		after time.Duration
		ports int
		on    int
	}{{400 * time.Millisecond, 1, 0}, {600 * time.Millisecond, 2, 0}, {600 * time.Millisecond, 3, 0}, {500 * time.Millisecond, 4, 3}} {
		a := questions(h, to.after)
		got := s.packets()
		if a.answered != a.questions || a.gap > 100*time.Millisecond {
			t.Errorf("%d of %d answered, none for %v: a port that answered was given up", a.answered, a.questions, a.gap)
		}
		if len(got) != to.ports || h.on.Load().number != to.on {
			t.Fatalf("packets to each port %v, on the %d.; want %d, on the %d.", got, h.on.Load().number+1, to.ports, to.on+1)
		}
	}
	if got := s.packets(); got[1] != tryCopies || got[2] != tryCopies || got[3] < 20 {
		t.Errorf("packets to each port %v", got)
	}
	if c, _ := m.Count(); c.Ports.Stops != 0 || c.Ports.Moves != 1 || len(l.Learned().Stops) != 0 {
		t.Errorf("told %+v, learned %+v", c.Ports, l.Learned())
	}
	// What comes late to one that was left is read still.
	if h.mu.Lock(); len(h.socks) != 4 {
		t.Errorf("%d sockets are read", len(h.socks))
	}
	h.mu.Unlock()
	time.Sleep(oldKept + 100*time.Millisecond)
	if h.mu.Lock(); len(h.socks) != 1 {
		t.Errorf("%d sockets are open yet", len(h.socks))
	}
	h.mu.Unlock()
}

// Four in a row that do not answer: for a minute none is tried, or until nothing comes on the
// one in use; then two are at once.
func TestAfterFourDeadOnesItStays(t *testing.T) {
	s := newFlowsTo(t, func(flow, n int) fate {
		if flow > 1 {
			return lost
		}
		return passes
	})
	h := s.hopper(t, HopperConfig{Limits: learnedToLeave(200 * time.Millisecond)})
	a := questions(h, 4*time.Second)
	got := s.packets()
	if len(got) != 1+triesMost || a.answered != a.questions {
		t.Fatalf("packets to each port %v; %d of %d answered", got, a.answered, a.questions)
	}
	if h.hold.rests.Before(time.Now().Add(triesRest - 4*time.Second)) {
		t.Errorf("it is tried again in %v", time.Until(h.hold.rests))
	}
	// Once that one is silent the minute is over.
	s.set(func(flow, n int) fate {
		if flow <= 2+triesMost {
			return lost
		}
		return passes
	})
	h.Stopped()
	if err := ask(h, "on two"); err != nil {
		t.Errorf("of two that were tried at once one is not dead: %v; packets to each port %v", err, s.packets())
	}
	if !h.hold.rests.IsZero() {
		t.Error("none is tried yet")
	}
}

// After a port that is silent two are tried at once, each packet going to both, in turn first
// to the one and to the other, until one answers.
func TestTwoPortsAreTriedAtOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		dead  func(flow int) bool
		fares fate
	}{
		"the first is lost":  {func(flow int) bool { return flow == 2 }, lost},
		"the second is lost": {func(flow int) bool { return flow == 3 }, lost},
		"the first is mute":  {func(flow int) bool { return flow == 2 }, mute},
		"the second is mute": {func(flow int) bool { return flow == 3 }, mute},
	} {
		t.Run(name, func(t *testing.T) {
			s := newFlowsTo(t, func(int, int) fate { return passes })
			l, m := NewLimits(Learned{}, nil, nil).OwnFirst(), &wire.Meter{}
			h := s.hopper(t, HopperConfig{Limits: l, Meter: m})
			for range 12 {
				if err := ask(h, "x"); err != nil {
					t.Fatal(err)
				}
			}
			s.set(func(flow, n int) fate {
				if flow == 1 {
					return lost
				}
				if tc.dead(flow) {
					return tc.fares
				}
				return passes
			})
			if ask(h, "silent") == nil {
				t.Fatal("answered")
			}
			h.Stopped()
			for range 3 {
				if err := ask(h, "on"); err != nil {
					t.Fatalf("%v; packets to each port %v", err, s.packets())
				}
			}
			got := s.packets()
			if len(got) != 3 || got[1]+got[2] != 4 || got[1] != 1 && got[2] != 1 {
				t.Errorf("packets to each port %v, want the first to two of them and the others to one", got)
			}
			// That the port was stopped is learned, and once.
			if c, _ := m.Count(); c.Ports.Stops != 1 || c.Ports.Moves != 1 || len(l.Learned().Stops) != 1 {
				t.Errorf("told %+v, learned %+v", c.Ports, l.Learned())
			}
		})
	}
	// Neither answers, and the next two do not either: one of the next is found.
	s := newFlowsTo(t, func(flow, n int) fate {
		if flow < 5 && !(flow == 1 && n < 9) {
			return lost
		}
		return passes
	})
	h := s.hopper(t, HopperConfig{})
	for range 8 {
		if err := ask(h, "x"); err != nil {
			t.Fatal(err)
		}
	}
	for in := 1; ask(h, "q") != nil; in++ {
		h.Stopped()
		if h.InARow() != in {
			t.Errorf("%d in a row, want %d", h.InARow(), in)
		}
		if in == 3 {
			t.Fatalf("no port is found; packets to each %v", s.packets())
		}
	}
	if h.InARow() != 0 {
		t.Error("one answers, and counts as silent")
	}
}

// Where nothing came at all one more port is tried after a while, and no other after that; and each
// packet goes to that and to the first.
func TestOneMoreIsTriedWhereNothingCame(t *testing.T) {
	for _, two := range []bool{false, true} {
		s := newFlowsTo(t, func(int, int) fate { return lost })
		h := s.hopper(t, HopperConfig{Two: two})
		had := 1
		if two {
			had = 2
		}
		for range 3 {
			h.WriteTo([]byte("x"), nil)
		}
		time.Sleep(tryWaits - 100*time.Millisecond)
		h.WriteTo([]byte("x"), nil)
		time.Sleep(50 * time.Millisecond)
		if n := len(s.packets()); n != had {
			t.Errorf("two at once %v: %d ports before the time, want %d", two, n, had)
		}
		for range 3 {
			time.Sleep(tryWaits)
			h.WriteTo([]byte("x"), nil)
		}
		time.Sleep(50 * time.Millisecond)
		got := s.packets()
		if len(got) != had+1 || slices.Max(got[:had]) != 7 || got[had] != 3 {
			t.Errorf("two at once %v: packets to each port %v", two, got)
		}
		s.set(func(flow, n int) fate {
			if flow == had+1 {
				return passes
			}
			return lost
		})
		for range 3 {
			if err := ask(h, "on"); err != nil {
				t.Fatal(err)
			}
		}
		if h.InARow() != 0 || h.on.Load().number != had {
			t.Errorf("two at once %v: on the %dth", two, h.on.Load().number)
		}
	}
}

// One that answers late, after it was given up for two others, is the one in use again where
// they do not answer.
func TestALateAnswerCounts(t *testing.T) {
	s := newFlowsTo(t, func(flow, n int) fate {
		if flow == 1 {
			return passes
		}
		return mute
	})
	h := s.hopper(t, HopperConfig{})
	for range 3 {
		if err := ask(h, "x"); err != nil {
			t.Fatal(err)
		}
	}
	was := h.on.Load()
	h.Stopped() // though it was the line that stood still
	time.Sleep(10 * time.Millisecond)
	h.came(was.sock, netip.AddrPortFrom(h.ip, was.port))
	a := questions(h, 1100*time.Millisecond)
	if h.on.Load() != was || a.gap > tryWaits+200*time.Millisecond {
		t.Errorf("it is on another port; nothing came for %v; packets to each %v", a.gap, s.packets())
	}
}

// Where a port lets few packets through the next has its turn at once, as the one before may be
// stopped by the time that it has answered; but where many a flow was found dead it is held there too.
func TestAPortThatLetsFewThroughIsLeftAtOnce(t *testing.T) {
	for _, dead := range []bool{false, true} {
		s := newFlowsTo(t, func(flow, n int) fate {
			if flow == 2 && dead {
				return lost
			}
			return passes
		})
		l := NewLimits(Learned{After: 10, Stops: []Stop{{At: time.Now(), Packets: 30}}, Known: 2, Calls: int(callsUseless), Judged: time.Now()}, nil, nil)
		if dead {
			l.dead.Store(deadEnough)
		}
		h := s.hopper(t, HopperConfig{Limits: l})
		for range 5 {
			if err := ask(h, "x"); err != nil {
				t.Fatal(err)
			}
		}
		for range 3 {
			h.WriteTo([]byte("x"), nil)
		}
		time.Sleep(50 * time.Millisecond)
		if got := s.packets(); len(got) != 2 || dead != (got[0] == 8) || !dead && got[0] != 5 {
			t.Errorf("dead flows %v: packets to each port %v", dead, got)
		}
		if on := h.on.Load().number; dead != (on == 0) {
			t.Errorf("dead flows %v: on the %dth", dead, on)
		}
	}
}

// A port that is held is left by how many packets it will have had by the time that the next has
// answered.
func TestThePacketsOfARoundTripAreCountedAhead(t *testing.T) {
	l := NewLimits(Learned{After: afterMost, Stops: []Stop{{At: time.Now(), Packets: 300}}, Known: 2, Calls: int(callsUseless), Judged: time.Now()}, nil, nil)
	h := &Hopper{limits: l, hold: &holding{soonest: 140 * time.Millisecond}}
	now := time.Now()
	for _, tc := range []struct {
		packets int64
		over    time.Duration
		soon    bool
	}{{31, 50 * time.Millisecond, false}, {40, 210 * time.Millisecond, true}, {40, time.Second, false}, {57, time.Second, true}, {64, time.Minute, true}} {
		f := &flow{}
		f.began.Store(now.Add(-tc.over).UnixNano())
		f.up.Store(tc.packets / 2)
		f.down.Store(tc.packets - tc.packets/2)
		if got := h.due(f, now, tryWaits); got != tc.soon {
			t.Errorf("%d packets in %v: to be left %v, want %v", tc.packets, tc.over, got, tc.soon)
		}
		if got := h.spent(f, now, false); got != (tc.packets >= afterMost) {
			t.Errorf("%d packets: spent %v", tc.packets, got)
		}
	}
}

// Two ports in a row that were not answered tell that many a flow is dead, and one that was is taken
// for none once it is late after all; where most are answered a few that were not tell nothing.
func TestWhatTellsThatManyAFlowIsDead(t *testing.T) {
	l := NewLimits(Learned{}, nil, nil)
	one, two := &flow{}, &flow{}
	l.fared(one, false)
	l.fared(one, false) // is one still
	if l.deads() {
		t.Error("one tells")
	}
	l.fared(two, false)
	if !l.deads() {
		t.Error("two in a row tell nothing")
	}
	l.fared(two, true)
	if l.deads() {
		t.Error("one that was late is taken for dead")
	}
	for range 100 {
		l.fared(&flow{}, false)
		for range 6 {
			l.fared(&flow{}, true)
		}
	}
	if l.deads() {
		t.Error("one of seven tells")
	}
	for range 100 {
		l.fared(&flow{}, false)
		l.fared(&flow{}, true)
	}
	for range 10 {
		l.fared(&flow{}, true)
	}
	if !l.deads() {
		t.Error("it is forgotten soon")
	}
	var none *Limits
	none.fared(one, false)
	if none.deads() {
		t.Error("nothing is known, and tells")
	}
}
