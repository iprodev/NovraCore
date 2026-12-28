// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"net"
	"sync"
	"testing"
	"time"
)

// portsLine is a line to a server's ports, one of them used at a time, as a
// QUIC connection has it: what goes on a port that is shut comes through once
// the connection has gone on to one that is not.
type portsLine struct {
	mu      sync.Mutex
	cond    *sync.Cond
	on      int
	shut    func(port int) bool
	trickle bool // packets come, though nothing of the session does
	older   bool // what comes does so on a port left before
	holds   bool // what goes is acknowledged, and comes through only later
	held    []byte
	server  net.Conn
	looks   int // how often it was asked since when it is quiet
	last    time.Time
	inARow  int
	left    []time.Time // when it was told that a port is silent
	rtt     time.Duration
}

func newPortsLine() *portsLine {
	l := &portsLine{last: time.Now(), shut: func(int) bool { return false }}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *portsLine) setShut(shut func(port int) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.shut = shut
	l.cond.Broadcast()
}

func (l *portsLine) Quiet() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.looks++
	if l.trickle {
		return time.Now()
	}
	return l.last
}

func (l *portsLine) Stopped() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.on++
	l.inARow++
	l.last = time.Now()
	l.left = append(l.left, l.last)
	l.cond.Broadcast()
}

func (l *portsLine) InARow() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inARow
}

func (l *portsLine) RTT() time.Duration { return l.rtt }

func (l *portsLine) portsLeft() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.left)
}

func (l *portsLine) pass(from, to net.Conn, down bool) {
	buf := make([]byte, 16<<10)
	for {
		n, err := from.Read(buf)
		if err != nil {
			to.Close()
			return
		}
		l.mu.Lock()
		if !down && l.holds {
			l.last, l.held = time.Now(), append(l.held, buf[:n]...)
			l.mu.Unlock()
			continue
		}
		for l.shut(l.on) {
			l.cond.Wait()
		}
		if down && !l.older {
			l.last, l.inARow = time.Now(), 0
		}
		l.mu.Unlock()
		if _, err := to.Write(buf[:n]); err != nil {
			from.Close()
			return
		}
	}
}

// portsRig is a client's session and its server's over one way on l, and when
// the way was said to be choked.
func portsRig(t *testing.T, l *portsLine) (a, b *durable, choked chan time.Time) {
	t.Helper()
	return portsRigOf(t, l, false)
}

// portsRigOf is portsRig, the ports being the device's own (wayOptions.ownPorts) or the server's.
func portsRigOf(t *testing.T, l *portsLine, own bool) (a, b *durable, choked chan time.Time) {
	t.Helper()
	a, b = newDurable(clientDurable, testLogger("client")), newDurable(serverDurable, nil)
	t.Cleanup(func() {
		l.setShut(func(int) bool { return false })
		a.Close()
		b.Close()
	})
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	l.server = b2
	go l.pass(a2, b2, false)
	go l.pass(b2, a2, true)
	choked = make(chan time.Time, 4)
	if _, err := a.attachWay(a1, 0, wayOptions{ports: l, ownPorts: own, onChoke: func(*way) { choked <- time.Now() }}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.attachWay(b1, 0, wayOptions{}); err != nil {
		t.Fatal(err)
	}
	go func() { // what is said is said back
		buf := make([]byte, 4<<10)
		for {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			b.Write(buf[:n])
		}
	}()
	say(t, a, 5*time.Second)
	// How long the line takes is known, not measured first while it is shut.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		a.mu.Lock()
		known := a.ways[0].rtt > 0
		a.mu.Unlock()
		if known {
			return a, b, choked
		}
		if time.Now().After(end) {
			t.Fatal("the way was not measured")
		}
	}
}

// say asks something and waits for the answer: how long it took.
func say(t *testing.T, a *durable, most time.Duration) time.Duration {
	t.Helper()
	began, got := time.Now(), make(chan error, 1)
	if _, err := a.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	go func() { _, err := a.Read(make([]byte, 1)); got <- err }()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(most):
		t.Fatalf("no answer after %v", most)
	}
	return time.Since(began)
}

// A way on whose port nothing comes any more goes on over the next, asks there
// at once, and is not taken for choked; what was asked is answered.
func TestAWayGoesOnOverTheNextPort(t *testing.T) {
	l := newPortsLine()
	a, _, choked := portsRig(t, l)
	for port := range 3 {
		l.setShut(func(p int) bool { return p == port })
		if took := say(t, a, 4*time.Second); took < portSilent || took > soonPingPorts*7/5+portSilent+300*time.Millisecond {
			t.Errorf("answered after %v", took)
		}
	}
	if len(l.left) != 3 || len(choked) != 0 {
		t.Errorf("%d ports left, choked %d times", len(l.left), len(choked))
	}
}

// Where the next ports are silent too, three are tried one after another, and
// the way is taken for choked only then; no sooner on a line of long round
// trips, and after five seconds at the most.
func TestThreePortsAreTried(t *testing.T) {
	for _, tc := range []struct {
		rtt         time.Duration
		left        int
		least, most time.Duration
	}{
		{0, 3, 4 * portSilent, 3900 * time.Millisecond},
		{400 * time.Millisecond, 3, 5 * time.Second, 6300 * time.Millisecond},
	} {
		t.Run(tc.rtt.String(), func(t *testing.T) {
			t.Parallel()
			l := newPortsLine()
			l.rtt = tc.rtt
			a, _, choked := portsRig(t, l)
			l.setShut(func(int) bool { return true })
			began := time.Now()
			a.Write([]byte("x"))
			select {
			case at := <-choked:
				l.mu.Lock()
				defer l.mu.Unlock()
				if took := at.Sub(began); took < tc.least || took > tc.most || len(l.left) != tc.left {
					t.Errorf("choked after %v and %d ports", took, len(l.left))
				}
				for i := 1; i < len(l.left); i++ {
					if gap := l.left[i].Sub(l.left[i-1]); gap < max(portSilent, 4*tc.rtt) {
						t.Errorf("port %d was given %v", i, gap)
					}
				}
			case <-time.After(8 * time.Second):
				t.Error("not taken for choked at all")
			}
		})
	}
}

// Three having been tried, and an answer having come late on one of those left,
// no more are: the way is taken for choked as soon as any other, and is not
// looked at all the time until then.
func TestNoMoreThanThreePortsAreTried(t *testing.T) {
	l := newPortsLine()
	a, _, choked := portsRig(t, l)
	l.setShut(func(int) bool { return true })
	a.Write([]byte("x"))
	select {
	case <-choked:
	case <-time.After(5 * time.Second):
		t.Fatal("not taken for choked")
	}
	l.mu.Lock()
	l.older = true
	l.mu.Unlock()
	l.setShut(func(int) bool { return false })
	if _, err := a.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	l.setShut(func(int) bool { return true })
	l.mu.Lock()
	l.looks = 0
	l.mu.Unlock()
	began := time.Now()
	a.Write([]byte("x"))
	select {
	case at := <-choked:
		if took := at.Sub(began); took < clientDurable.chokeAfter-100*time.Millisecond || took > clientDurable.chokeAfter+800*time.Millisecond {
			t.Errorf("choked after %v", took)
		}
	case <-time.After(6 * time.Second):
		t.Error("not taken for choked the second time")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.left) != portsInARow || l.looks > 200 {
		t.Errorf("%d ports left; looked at %d times", len(l.left), l.looks)
	}
}

// A port on which packets do come is not left, though what was asked is not
// answered: they may have to be sent again. The way is given five seconds before
// it is taken for choked.
func TestAPortThatBringsPacketsIsKept(t *testing.T) {
	l := newPortsLine()
	a, _, choked := portsRig(t, l)
	l.mu.Lock()
	l.trickle = true
	l.mu.Unlock()
	l.setShut(func(int) bool { return true })
	began := time.Now()
	a.Write([]byte("x"))
	select {
	case at := <-choked:
		if took := at.Sub(began); took < portsWithin || took > portsWithin+1300*time.Millisecond {
			t.Errorf("choked after %v", took)
		}
	case <-time.After(8 * time.Second):
		t.Error("not taken for choked at all")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.left) != 0 || l.looks > 200 {
		t.Errorf("%d ports left; looked at %d times", len(l.left), l.looks)
	}
}

// The far end acknowledges what comes, and its answer waits for much that it
// sends again first, as after a port was stopped: the port is asked once more
// before it is left, and kept.
func TestAPortIsAskedAgainBeforeItIsLeft(t *testing.T) {
	const later = 2 * time.Second
	l := newPortsLine()
	a, _, choked := portsRig(t, l)
	l.mu.Lock()
	l.holds = true
	l.mu.Unlock()
	time.AfterFunc(later, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.holds = false
		l.server.Write(l.held)
	})
	if took := say(t, a, 5*time.Second); took < later || took > later+300*time.Millisecond {
		t.Errorf("answered after %v", took)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.left) != 0 || len(choked) != 0 {
		t.Errorf("%d ports left, choked %d times", len(l.left), len(choked))
	}
}

// Packets having come after what was asked, and then none: the port is left as
// soon as nothing has come for as long as on any other, and no way is taken for
// choked before.
func TestAPortThatFallsSilentLaterIsLeft(t *testing.T) {
	const later = 2200 * time.Millisecond // nearly as long as any other way is given
	l := newPortsLine()
	a, _, choked := portsRig(t, l)
	l.mu.Lock()
	l.trickle = true
	l.mu.Unlock()
	l.setShut(func(p int) bool { return p == 0 })
	time.AfterFunc(later, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.trickle, l.last = false, time.Now()
	})
	if took := say(t, a, 5*time.Second); took < later+portSilent || took > later+portSilent+400*time.Millisecond {
		t.Errorf("answered after %v", took)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.left) != 1 || len(choked) != 0 {
		t.Errorf("%d ports left, choked %d times", len(l.left), len(choked))
	}
}

// A write that waits, the port having been stopped, goes on over the next.
func TestAWriteThatWaitsGoesOnOverTheNextPort(t *testing.T) {
	l := newPortsLine()
	a, b, choked := portsRig(t, l)
	l.setShut(func(p int) bool { return p == 0 })
	began := time.Now()
	const size = 1 << 20
	go a.Write(make([]byte, size))
	for b.hasReceived() < size {
		if time.Since(began) > 5*time.Second {
			t.Fatalf("%d bytes came", b.hasReceived())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(l.left) != 1 || len(choked) != 0 {
		t.Errorf("%d ports left, choked %d times, after %v", len(l.left), len(choked), time.Since(began))
	}
}

// With nothing asked no port is left, however quiet it is.
func TestAnIdleWayKeepsItsPort(t *testing.T) {
	l := newPortsLine()
	a, _, choked := portsRig(t, l)
	time.Sleep(3 * time.Second)
	say(t, a, time.Second)
	if len(l.left) != 0 || len(choked) != 0 {
		t.Errorf("%d ports left, choked %d times", len(l.left), len(choked))
	}
}

// A way over HTTP/3 goes on over another of the device's ports, which the network mostly does
// not let it: another connection is asked for as the first port falls silent, and not after
// three were tried. It goes on over the next port all the same, where it is let.
func TestAnotherConnectionIsMadeAtTheFirstSilenceOfItsOwnPorts(t *testing.T) {
	l := newPortsLine()
	a, _, choked := portsRigOf(t, l, true)
	l.setShut(func(int) bool { return true })
	began := time.Now()
	if _, err := a.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	select {
	case at := <-choked:
		if took := at.Sub(began); took > soonPingPorts*3/2+portSilent+300*time.Millisecond {
			t.Errorf("another connection was asked for only after %v", took)
		}
		if n := l.portsLeft(); n != 1 {
			t.Errorf("another connection was asked for after %d ports", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no other connection was asked for")
	}
	l.setShut(func(int) bool { return false })
	got := make(chan error, 1)
	go func() { _, err := a.Read(make([]byte, 1)); got <- err }()
	select {
	case err := <-got:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(3 * time.Second):
		t.Error("it did not go on over the port that is let be")
	}
}
