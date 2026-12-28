// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"fmt"
	"math/rand/v2"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/transport"
)

// leavingWay adds a way between a and b that each end can let go, and
// returns it on each end, and how many times either was lost.
func leavingWay(t *testing.T, a, b *durable) (*gate, *way, *way, *atomic.Int32) {
	t.Helper()
	g := newGate()
	var lost atomic.Int32
	onLost := func(error) { lost.Add(1) }
	ra, rb := a.hasReceived(), b.hasReceived()
	wa, err := a.attachWay(g.a, rb, wayOptions{onLost: onLost, leaves: true})
	if err != nil {
		t.Fatal(err)
	}
	wb, err := b.attachWay(g.b, ra, wayOptions{onLost: onLost, leaves: true})
	if err != nil {
		t.Fatal(err)
	}
	return g, wa, wb, &lost
}

func waysOf(d *durable) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.ways)
}

func resentBy(d *durable) uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.resent
}

func gone(w *way) bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

// A way let go while bytes stream both ways: the next way carries on with
// nothing lost and nothing sent twice, the way is closed at both ends, and
// neither takes it for lost. Either end may ask.
func TestDurableLetsAWayGo(t *testing.T) {
	for _, asker := range []string{"client", "server"} {
		t.Run(asker, func(t *testing.T) {
			a, b := newDurable(quick(), nil), newDurable(quick(), nil)
			defer a.Close()
			defer b.Close()
			_, oldA, oldB, lost := leavingWay(t, a, b)
			both(t, a, b, 8<<20, func(stop <-chan struct{}) {
				time.Sleep(100 * time.Millisecond)
				_, _, _, lostNew := leavingWay(t, a, b)
				defer func() {
					if n := lostNew.Load(); n != 0 {
						t.Errorf("the new way was lost %d times", n)
					}
				}()
				if asker == "client" {
					a.retire(oldA)
				} else {
					b.retire(oldB)
				}
				deadline := time.Now().Add(5 * time.Second)
				for !gone(oldA) || !gone(oldB) {
					if time.Now().After(deadline) {
						t.Error("the way let go is still open")
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			})
			if n := lost.Load(); n != 0 {
				t.Errorf("the way let go was taken for lost %d times", n)
			}
			if na, nb := waysOf(a), waysOf(b); na != 1 || nb != 1 {
				t.Errorf("ways left: %d and %d, want 1 and 1", na, nb)
			}
			if ra, rb := resentBy(a), resentBy(b); ra != 0 || rb != 0 {
				t.Errorf("bytes sent again: %d and %d, want none", ra, rb)
			}
		})
	}
}

// A far end that does not answer: the way is let go after leaveWait all
// the same, and what it had under way goes on the other.
func TestDurableLetsAWayGoUnanswered(t *testing.T) {
	defer func(w time.Duration) { leaveWait = w }(leaveWait)
	leaveWait = 300 * time.Millisecond
	a, b := newDurable(quick(), testLogger("a")), newDurable(quick(), testLogger("b"))
	defer a.Close()
	defer b.Close()
	g := newGate()
	var lost atomic.Int32
	oldA, err := a.attachWay(g.a, 0, wayOptions{onLost: func(error) { lost.Add(1) }, leaves: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.attachWay(g.b, 0, wayOptions{leaves: true}); err != nil {
		t.Fatal(err)
	}
	both(t, a, b, 4<<20, func(stop <-chan struct{}) {
		time.Sleep(100 * time.Millisecond)
		leavingWay(t, a, b)
		g.silent.Store(true)
		a.retire(oldA)
		deadline := time.Now().Add(5 * time.Second)
		for !gone(oldA) {
			if time.Now().After(deadline) {
				t.Error("the way was not let go")
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	if n := lost.Load(); n != 0 {
		t.Errorf("the way let go was taken for lost %d times", n)
	}
}

// A way that cannot be asked (the far end is older) is let go at once.
func TestDurableLetsGoAWayThatCannotBeAsked(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	defer a.Close()
	defer b.Close()
	join(t, a, b)
	join(t, a, b)
	a.mu.Lock()
	first := a.ways[0]
	a.mu.Unlock()
	both(t, a, b, 1<<20, func(stop <-chan struct{}) {
		a.retire(first)
	})
	if !gone(first) {
		t.Error("the way was not let go")
	}
}

// A session renews its way's connection when due: new connections take it
// up, the old ones are closed, and a stream open across carries every
// byte once; the server keeps the one session.
func TestSessionRenewsItsWay(t *testing.T) {
	defer func(c time.Duration) { renewCheck = c }(renewCheck)
	renewCheck = 50 * time.Millisecond
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	env := transport.Env{Renew: transport.Renewal{After: [2]time.Duration{300 * time.Millisecond, 400 * time.Millisecond}}}
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	transfer(t, stream, 8<<20, 5*time.Millisecond, nil)
	if n := w.connections(); n < 3 {
		t.Errorf("%d connections over the way; it was not renewed", n)
	}
	if n := srv.sessions.Len(); n != 1 {
		t.Errorf("the server has %d sessions, want the one", n)
	}
	deadline := time.Now().Add(3 * time.Second)
	for w.open.Load() > 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := w.open.Load(); n > 1 {
		t.Errorf("%d connections open; the old ones were not closed", n)
	}
	if d := tn.current().d; d != nil && resentBy(d) != 0 {
		t.Errorf("the client sent %d bytes again", resentBy(d))
	}
}

// By bytes: a connection is renewed once it has carried its share.
func TestSessionRenewsItsWayByBytes(t *testing.T) {
	defer func(c time.Duration) { renewCheck = c }(renewCheck)
	renewCheck = 20 * time.Millisecond
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	env := transport.Env{Renew: transport.Renewal{Bytes: [2]uint64{2 << 20, 3 << 20}}}
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	transfer(t, stream, 8<<20, 2*time.Millisecond, nil)
	if n := w.connections(); n < 3 {
		t.Errorf("%d connections over the way; it was not renewed by what it carried", n)
	}
}

// A server that cannot let a way go: the connection is kept, not renewed.
func TestSessionDoesNotRenewWithAnOlderServer(t *testing.T) {
	defer func(c time.Duration) { renewCheck = c }(renewCheck)
	renewCheck = 20 * time.Millisecond
	serverLeaves = false
	defer func() { serverLeaves = true }()
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	env := transport.Env{Renew: transport.Renewal{After: [2]time.Duration{50 * time.Millisecond, 50 * time.Millisecond}}}
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	transfer(t, stream, 1<<20, 3*time.Millisecond, nil)
	if n := w.connections(); n != 1 {
		t.Errorf("%d connections over the way, want the one", n)
	}
}

func TestPick(t *testing.T) {
	r := [2]time.Duration{time.Second, 2 * time.Second}
	for range 200 {
		if v := pick(r); v < r[0] || v > r[1] {
			t.Fatalf("pick(%v) = %v", r, v)
		}
	}
	if v := pick([2]uint64{}); v != 0 {
		t.Errorf("pick of nothing = %d", v)
	}
	if v := pick([2]uint64{5, 5}); v != 5 {
		t.Errorf("pick(5, 5) = %d", v)
	}
}

// In split, a way that falls silent with bytes under way, beside one whose
// window is full of what came after them: what it had goes again on the
// other, though that one's window is full, and everything arrives. (Before,
// the other's window never emptied: the far end could not say it had what
// came after the gap until the gap came.)
func TestDurableSplitWayFallsSilent(t *testing.T) {
	for range 3 {
		a, b := newDurable(quick(), nil), newDurable(quick(), nil)
		a.split, b.split = true, true
		g1 := join(t, a, b)
		join(t, a, b)
		both(t, a, b, 4<<20, func(stop <-chan struct{}) {
			time.Sleep(50 * time.Millisecond)
			g1.silent.Store(true)
		})
		a.Close()
		b.Close()
	}
}

func TestAhead(t *testing.T) {
	const s, ms = time.Second, time.Millisecond
	for _, tc := range []struct {
		name         string
		soon         time.Duration
		much         uint64
		makes, lived time.Duration
		carried      uint64
		wantSoon     time.Duration
		wantMuch     uint64
	}{
		{"nothing learned", 0, 0, s, 3 * s, 5000, 0, 0},
		{"made at once", 3 * s, 6000, 0, s, 1000, 3 * s, 6000},
		{"by what goes meanwhile", 3 * s, 6000, 500 * ms, 2 * s, 4000, 2500 * ms, 5000},
		{"by no more than half", 3 * s, 6000, 9 * s, 2 * s, 4000, 1500 * ms, 3000},
		{"just made", 3 * s, 6000, 500 * ms, 0, 0, 2500 * ms, 6000},
		{"by time alone", 3 * s, 0, s, 2 * s, 4000, 2 * s, 0},
	} {
		if soon, much := ahead(tc.soon, tc.much, tc.makes, tc.lived, tc.carried); soon != tc.wantSoon || much != tc.wantMuch {
			t.Errorf("%s: %v, %d; want %v, %d", tc.name, soon, much, tc.wantSoon, tc.wantMuch)
		}
	}
}

// A connection that takes long to be made is begun as much sooner: the new one is there
// when the one before has lived, and carried, half of what the network lets one, and not
// so long after that it is stopped meanwhile.
func TestConnectionsThatTakeLongAreBegunSooner(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	w.within.Store(int64(3 * time.Second))
	lim := limits.New(limits.Learned{After: 1500 * time.Millisecond, Bytes: 1 << 40, Known: 2, Stops: []limits.Stop{{At: time.Now(), Carried: limits.Carried{Bytes: 1 << 41, Lived: 3 * time.Second}}}}, nil, nil)
	var stopped atomic.Int32
	env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }, Ways: func(n transport.WayNews) {
		if n.Lost && n.Choked {
			stopped.Add(1)
		}
	}}
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	w.slow.Store(int64(700 * time.Millisecond))
	tn.makes.Store(int64(700 * time.Millisecond))
	var ages []time.Duration
	made, at := w.made.Load(), time.Now()
	for end := time.Now().Add(9 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		askEcho(t, stream, 1000)
		if n := w.made.Load(); n != made {
			made, ages, at = n, append(ages, time.Since(at).Round(10*time.Millisecond)), time.Now()
		}
	}
	t.Logf("%d connections, one begun after %v", made, ages)
	if stopped.Load() > 0 {
		t.Errorf("%d were stopped", stopped.Load())
	}
	// Begun 0.8 s after the one before was made, which was 0.7 s after that was begun.
	for i, a := range ages {
		if i > 0 && (a < 1300*time.Millisecond || a > 1900*time.Millisecond) {
			t.Errorf("one was begun %v after the one before", a)
		}
	}
	if len(ages) < 4 {
		t.Errorf("only %d were made", len(ages))
	}
}

// Where the network stops each connection after some seconds, and one was, the next is
// made anew before, and so on: no more are stopped, and what is asked all the while is
// answered as soon as ever. With nothing learned, or it turned off, each is stopped.
func TestConnectionsAreMadeAnewBeforeTheyAreStopped(t *testing.T) {
	for _, learns := range []bool{true, false} {
		t.Run(fmt.Sprint(learns), func(t *testing.T) {
			t.Parallel()
			srv := startEchoServer(t, true)
			w := newChokingWay(t, srv.addr)
			w.within.Store(int64(3 * time.Second))
			lim := limits.New(limits.Learned{}, nil, nil)
			env := transport.Env{Trial: transport.NewGate()}
			if learns {
				env.Limits = func() *limits.Limits { return lim }
			}
			var stopped atomic.Int32
			env.Ways = func(n transport.WayNews) {
				if n.Lost && n.Choked {
					stopped.Add(1)
					// On the loopback a packet holds as much as forty do elsewhere.
					lim.Stopped(n.Made, n.Idle, limits.Carried{Bytes: n.Carried, Lived: n.Lived})
				}
			}
			tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
			stream, err := tn.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			var slow []time.Duration
			for end := time.Now().Add(25 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
				if took := askEcho(t, stream, 20<<10); took > time.Second {
					slow = append(slow, took.Round(10*time.Millisecond))
				}
			}
			t.Logf("%d connections, %d stopped, answers after %v", w.made.Load(), stopped.Load(), slow)
			switch n := stopped.Load(); {
			case learns && (n < 1 || n > 2 || len(slow) > 2):
				t.Errorf("%d were stopped", n)
			case !learns && n < 3:
				t.Errorf("only %d were stopped, with nothing learned", n)
			}
			if told := lim.Tell(); learns && told.Anew < 8 {
				t.Errorf("%d were made anew in time", told.Anew)
			}
		})
	}
}

// One that nothing goes on is made anew once at the most, and then left as it is, though
// the network stops it: a device in a pocket makes no connections. What goes on it then
// is answered at once all the same, over another made for it, where the network has
// stopped it and where it has not; and nothing is learned of it.
func TestAnIdleConnectionIsLeftAsItIs(t *testing.T) {
	for _, stopped := range []bool{true, false} {
		t.Run(fmt.Sprint(stopped), func(t *testing.T) {
			t.Parallel()
			srv := startEchoServer(t, true)
			w := newChokingWay(t, srv.addr)
			if stopped {
				w.within.Store(int64(2 * time.Second))
			}
			now := time.Now()
			lim := limits.New(limits.Learned{After: time.Second, Bytes: 1 << 40, Known: 2,
				Stops: []limits.Stop{{At: now, Carried: limits.Carried{Bytes: 1 << 41, Lived: 2 * time.Second}}, {At: now, Carried: limits.Carried{Bytes: 1 << 41, Lived: 2 * time.Second}}}}, nil, nil)
			env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }}
			tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
			stream, err := tn.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			for round := range 2 {
				askEcho(t, stream, 1000)
				before := w.made.Load()
				time.Sleep(4 * time.Second)
				if n := w.made.Load() - before; n > 1 {
					t.Errorf("round %d: %d connections were made while nothing went", round, n)
				}
				before = w.made.Load()
				if took := askEcho(t, stream, 1000); took > 500*time.Millisecond {
					t.Errorf("round %d: answered after %v", round, took)
				}
				// Where the network has not stopped it the answer comes on it, sooner than the
				// other is made.
				for end := time.Now().Add(2 * time.Second); w.made.Load() == before && time.Now().Before(end); {
					time.Sleep(10 * time.Millisecond)
				}
				if n := w.made.Load() - before; n != 1 {
					t.Errorf("round %d: %d connections were made for what went then", round, n)
				}
			}
			if told := lim.Tell(); told.Again != 0 {
				t.Errorf("%d were taken to have been stopped", told.Again)
			}
		})
	}
}

// One that the network stopped just before it was to be made anew is told of as one that
// was stopped, and is not one made anew in time; and what waited on it is answered as
// soon as the next is there.
func TestOneStoppedAsItIsMadeAnew(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	w.within.Store(int64(2 * time.Second))
	much := limits.Carried{Bytes: 1 << 41, Lived: 2 * time.Hour}
	lim := limits.New(limits.Learned{After: 2700 * time.Millisecond, Bytes: 1 << 40, Known: 2, Stops: []limits.Stop{{At: time.Now(), Carried: much}}}, nil, nil)
	stopped := make(chan transport.WayNews, 16)
	env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }, Ways: func(n transport.WayNews) {
		if n.Lost && n.Choked {
			stopped <- n
		}
	}}
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var longest time.Duration
	for end := time.Now().Add(4 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		longest = max(longest, askEcho(t, stream, 1000))
	}
	if longest > 1300*time.Millisecond {
		t.Errorf("an answer took %v", longest)
	}
	select {
	case n := <-stopped:
		if n.Lived < 1800*time.Millisecond || n.Lived > 2200*time.Millisecond || n.Idle > 500*time.Millisecond {
			t.Errorf("told of one that lived %v, idle before for %v", n.Lived, n.Idle)
		}
	case <-time.After(5 * time.Second):
		t.Error("the one stopped is not told of")
	}
	if told := lim.Tell(); told.Anew != 0 {
		t.Errorf("%d count as made anew in time", told.Anew)
	}
}

// Where the network stops each connection after a second and a half, or two and a half, as it
// does those over HTTP/3 in places, another takes the place of each before, from the first
// that was stopped on, however much longer any lived; and as the whole line stands still for
// a while, which stops none, what waited goes on as soon as that is over.
func TestConnectionsThatLiveForASecondOrTwo(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	lives := func() { w.within.Store(int64(1400+rand.IntN(1100)) * int64(time.Millisecond)) }
	lim := limits.New(limits.Learned{}, nil, nil).ByTime()
	var stopped atomic.Int32
	env := transport.Env{Trial: transport.NewGate(), Limits: func() *limits.Limits { return lim }, Ways: func(n transport.WayNews) {
		if n.Lost && n.Choked {
			stopped.Add(1)
			lim.Stopped(n.Made, n.Idle, limits.Carried{Bytes: n.Carried, Lived: n.Lived})
		}
	}}
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), env)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	limited := false
	ask := func(for_ time.Duration) (slow []time.Duration) {
		for end := time.Now().Add(for_); time.Now().Before(end); time.Sleep(30 * time.Millisecond) {
			if limited {
				lives()
			}
			if took := askEcho(t, stream, 2000); took > time.Second {
				slow = append(slow, took.Round(10*time.Millisecond))
			}
		}
		return slow
	}
	if slow := ask(3 * time.Second); len(slow) > 0 || w.made.Load() > 2 {
		t.Errorf("with none stopped %d connections were made, and answers took %v", w.made.Load(), slow)
	}
	w.stopAll()
	limited = true
	lives()
	slow := ask(15 * time.Second)
	t.Logf("%d connections, %d stopped, answers after %v", w.made.Load(), stopped.Load(), slow)
	// (The first lived for 3 s: by half of that one or two more are stopped.)
	if n := stopped.Load(); n < 1 || n > 4 || len(slow) > 4 {
		t.Errorf("%d were stopped, %d answers took over a second", n, len(slow))
	}
	if n := w.made.Load(); n < 8 {
		t.Errorf("%d connections were made in 15 s", n)
	}
	w.stallFor(3 * time.Second)
	began := time.Now()
	if askEcho(t, stream, 2000); time.Since(began) > 4*time.Second {
		t.Errorf("what was asked as the line stood still for 3 s was answered after %v", time.Since(began))
	}
	if slow := ask(4 * time.Second); len(slow) > 1 {
		t.Errorf("after the line had stood still answers took %v", slow)
	}
}
