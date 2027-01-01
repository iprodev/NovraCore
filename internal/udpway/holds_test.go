// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"fmt"
	"net"
	"net/netip"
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

// deadOnes is a network where flows are known to be dead from their beginning.
func deadOnes() *Deads { return NewDeads(Dead{At: time.Now()}, nil, nil) }

// Where many a flow is dead the port in use is held until the next has answered: three packets
// go to each that is tried, 0.6 s is waited for it, and nothing that is asked meanwhile goes
// unanswered.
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
	m := &wire.Meter{}
	l := NewLimits(Learned{Within: 200 * time.Millisecond, Known: 2, Calls: int(callsUseless), Judged: time.Now()}, nil, nil).On(deadOnes())
	h := s.hopper(t, HopperConfig{Limits: l, Meter: m})
	// It is known from before that flows are dead: the first packets go to two at once. Here they
	// both answer, and one is left.
	s.set(func(int, int) fate { return passes })
	if err := ask(h, "first"); err != nil {
		t.Fatal(err)
	}
	s.set(func(flow, n int) fate {
		switch flow {
		case 3:
			return lost
		case 4:
			return mute
		}
		return passes
	})
	began := time.Now()
	a := questions(h, 1600*time.Millisecond)
	got := s.packets()
	if a.answered != a.questions || a.gap > 200*time.Millisecond {
		t.Errorf("%d of %d answered, none for %v: a port that answered was given up", a.answered, a.questions, a.gap)
	}
	// After 0.1 s, half of what a port is used for, one is tried, and two more each 0.6 s later;
	// the last answers, and is tried for no more than that.
	if len(got) < 5 || got[2] != tryCopies || got[3] != tryCopies {
		t.Fatalf("packets to each port %v, after %v", got, time.Since(began))
	}
	if c, _ := m.Count(); c.Ports.Stops != 0 || c.Ports.Moves < 1 || l.After() != 0 {
		t.Errorf("told %+v, learned %+v", c.Ports, l.Learned())
	}
}

// Four in a row that do not answer: for a minute none is tried, or until nothing comes on the
// one in use; then two are at once.
func TestAfterFourDeadOnesItStays(t *testing.T) {
	s := newFlowsTo(t, func(int, int) fate { return passes })
	l := NewLimits(Learned{Within: 200 * time.Millisecond, Known: 2, Calls: int(callsUseless), Judged: time.Now()}, nil, nil).On(deadOnes())
	h := s.hopper(t, HopperConfig{Limits: l})
	if err := ask(h, "first"); err != nil {
		t.Fatal(err)
	}
	s.set(func(flow, n int) fate {
		if flow > 2 {
			return lost
		}
		return passes
	})
	a := questions(h, 4*time.Second)
	got := s.packets()
	if len(got) != 2+triesMost || a.answered != a.questions {
		t.Fatalf("packets to each port %v; %d of %d answered", got, a.answered, a.questions)
	}
	if h.hold.rests.Before(time.Now().Add(triesRest - 4*time.Second)) {
		t.Errorf("it is tried again in %v", time.Until(h.hold.rests))
	}
	// Once that one is silent the minute is over.
	s.set(func(flow, n int) fate {
		if flow <= 3+triesMost {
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

// Where it is not known that any flow is dead the next port is gone on to at once, as ever, and
// the one before is gone back to where the next does not answer. Once two did not that is known, on
// the network, and is kept.
func TestAPortIsGoneBackTo(t *testing.T) {
	kept := make(chan struct{}, 8)
	d := NewDeads(Dead{}, nil, func() { kept <- struct{}{} })
	s := newFlowsTo(t, func(flow, n int) fate {
		if flow == 2 || flow == 4 {
			return lost
		}
		return passes
	})
	l := NewLimits(Learned{Within: 700 * time.Millisecond, Known: 2, Calls: int(callsUseless), Judged: time.Now()}, nil, nil).On(d)
	h := s.hopper(t, HopperConfig{Limits: l})
	a := questions(h, 1600*time.Millisecond)
	// Of those that went on the dead one for 0.6 s none is answered; of the others each is.
	got := s.packets()
	if a.gap < tryWaits || a.gap > tryWaits+200*time.Millisecond {
		t.Errorf("nothing came for %v, packets to each port %v", a.gap, got)
	}
	if len(got) < 3 || got[1] < 30 || got[2] < 5 {
		t.Fatalf("packets to each port %v", got)
	}
	if d.Known(time.Now()) {
		t.Error("one alone may be chance")
	}
	questions(h, 1600*time.Millisecond)
	if !d.Known(time.Now()) {
		t.Errorf("two were dead: %+v; packets to each port %v", d.Learned(), s.packets())
	}
	select {
	case <-kept:
	case <-time.After(time.Second):
		t.Error("it is not kept")
	}
	// A way made later on the network goes by it, and so does one of the next run.
	for _, d := range []*Deads{d, NewDeads(d.Learned(), nil, nil)} {
		later := s.hopper(t, HopperConfig{Limits: NewLimits(Learned{}, nil, nil).On(d)})
		if len(later.hold.tries) != 1 {
			t.Error("a way made later begins over one port")
		}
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

// What one connection knows of dead flows is forgotten once many that were gone on to were
// answered, one after another, and a day after the last was seen.
func TestDeadsAreForgotten(t *testing.T) {
	now := time.Now()
	d := NewDeads(Dead{}, nil, nil)
	for i, tc := range []struct {
		after time.Duration
		known bool
	}{{0, false}, {deadsWithin, false}, {deadsWithin + time.Minute, true}} {
		if d.Saw(now.Add(tc.after)); d.Known(now.Add(tc.after)) != tc.known {
			t.Errorf("after %d: %v", i+1, !tc.known)
		}
	}
	now = now.Add(deadsWithin + time.Minute)
	if d.Known(now.Add(deadFor)) {
		t.Error("known a day later")
	}
	for range deadsNone - 1 {
		d.answered()
	}
	if !d.Known(now) {
		t.Error("forgotten too soon")
	}
	if d.answered(); d.Known(now) || d.Learned() != (Dead{}) {
		t.Errorf("known still: %+v", d.Learned())
	}
	if !(Dead{}).Stale(now) || (Dead{At: now}).Stale(now.Add(deadFor-time.Minute)) {
		t.Error("what is stale is another")
	}
	var none *Deads
	if none.Saw(now); none.Known(now) {
		t.Error("nothing knows something")
	}
	none.answered()
}
