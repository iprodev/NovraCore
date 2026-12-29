// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"testing"
	"time"
)

// answers has w answer a ping at now after took, as the reader notes it.
func (w *way) answers(d *durable, now time.Time, took time.Duration) {
	w.heard, w.sample = now, took
	if w.rtt == 0 {
		w.rtt = took
	} else {
		w.rtt = (7*w.rtt + took) / 8
	}
	if w.stalled {
		w.stalled, w.upSince = false, now
		w.minRTT = took
	}
	d.reconsider(now)
}

// Two ways, as seen on a mobile network: one that took 153 ms and now takes
// 370, stopping for a while every two or three seconds, and one that
// answers all along but takes two seconds. The first is not taken back
// after each stop, only once it has answered for a while, longer the more
// often it stopped; and once it has for a minute, its stops are forgotten.
func TestAWayThatStopsSettlesFirst(t *testing.T) {
	d := newDurable(clientDurable, nil)
	start := time.Now()
	at := func(s float64) time.Time { return start.Add(time.Duration(s * float64(time.Second))) }
	quick := &way{name: "quick", rtt: 345 * time.Millisecond, minRTT: 153 * time.Millisecond, heard: start, wake: make(chan struct{}, 1)}
	slow := &way{name: "slow", rtt: 2064 * time.Millisecond, minRTT: 2064 * time.Millisecond, heard: start, wake: make(chan struct{}, 1)}
	d.ways, d.primary = []*way{quick, slow}, quick

	moves := 0
	now := 0.0
	for range 5 {
		d.passOver(quick)
		if d.primary != slow {
			t.Fatal("the way that answers does not carry the session")
		}
		now += 1
		for range 3 { // answers again for two seconds, then stops
			quick.answers(d, at(now), 370*time.Millisecond)
			slow.answers(d, at(now), 2*time.Second)
			if d.primary == quick {
				moves++
			}
			now += 0.7
		}
	}
	if moves != 0 {
		t.Errorf("the way that stops every two seconds was taken back %d times", moves)
	}

	// It stops no more: taken back, but not at once.
	from := now
	for d.primary != quick && now < from+120 {
		quick.answers(d, at(now), 370*time.Millisecond)
		slow.answers(d, at(now), 2*time.Second)
		now += 2.5
	}
	if waited := now - from; waited < 30 || waited > 75 {
		t.Errorf("taken back after %.0f s of answering, having stopped five times", waited)
	}
	for range 30 {
		quick.answers(d, at(now), 370*time.Millisecond)
		now += 2.5
	}
	d.passOver(quick)
	if quick.stalls != 1 {
		t.Errorf("after a minute without a stop, %d stops are remembered", quick.stalls)
	}

	// Stopped once, a few seconds do.
	d = newDurable(clientDurable, nil)
	quick.stalls, quick.stalled, quick.heard = 0, false, at(now)
	d.ways, d.primary = []*way{quick, slow}, quick
	d.passOver(quick)
	from = now
	for d.primary != quick && now < from+60 {
		now += 1
		quick.answers(d, at(now), 370*time.Millisecond)
		slow.answers(d, at(now), 2*time.Second)
	}
	if waited := now - from; waited < 5 || waited > 8 {
		t.Errorf("taken back after %.0f s, having stopped once", waited)
	}
}

// A way is taken by how long it takes now: one that was quick, and now
// takes as long as the way in use, is not.
func TestAWayIsTakenByWhatItTakesNow(t *testing.T) {
	d := newDurable(clientDurable, nil)
	now := time.Now()
	was := &way{rtt: 900 * time.Millisecond, sample: 1100 * time.Millisecond, minRTT: 150 * time.Millisecond, heard: now, wake: make(chan struct{}, 1)}
	in := &way{rtt: time.Second, minRTT: time.Second, heard: now, wake: make(chan struct{}, 1)}
	d.ways, d.primary = []*way{was, in}, in
	d.reconsider(now)
	if d.primary != in {
		t.Error("moved to a way that took 150 ms once and takes a second now")
	}
	was.rtt, was.sample = 200*time.Millisecond, 180*time.Millisecond
	d.reconsider(now)
	if d.primary != was {
		t.Error("did not move to a way that takes a fifth of the time")
	}
}

// A way that is much quicker, but was not heard of for a while, may have stopped
// since, as where a network stopped all there were: the session is not moved to
// it from one that answers before it was asked, and answered.
func TestAWayNotHeardOfIsAskedFirst(t *testing.T) {
	d := newDurable(clientDurable, nil)
	now := time.Now()
	was := &way{rtt: 160 * time.Millisecond, minRTT: 150 * time.Millisecond, heard: now.Add(-3 * time.Second), wake: make(chan struct{}, 1)}
	in := &way{rtt: 500 * time.Millisecond, minRTT: 500 * time.Millisecond, heard: now, wake: make(chan struct{}, 1)}
	for _, last := range []bool{false, true} { // off a way over DNS too
		in.last = last
		d.ways, d.primary = []*way{was, in}, in
		was.heard, was.pingNow = now.Add(-3*time.Second), false
		if in.answers(d, now, 500*time.Millisecond); d.primary != in {
			t.Errorf("over DNS %v: moved to a way that said nothing for three seconds", last)
		}
		if !was.pingNow {
			t.Errorf("over DNS %v: the way was not asked", last)
		}
		if was.answers(d, now.Add(160*time.Millisecond), 160*time.Millisecond); d.primary != was {
			t.Errorf("over DNS %v: not moved to the way once it answered", last)
		}
	}
}

// Where the way in use fell silent, one that was not heard of since it was asked
// may have stopped with it, however quick it was: the session goes on over one
// that was heard of since; and where there is none, no way counts as answering.
func TestAWayThatMayHaveStoppedToo(t *testing.T) {
	d := newDurable(clientDurable, nil)
	now := time.Now()
	asked := now.Add(-3 * time.Second)
	newWay := func(name string, rtt, heard time.Duration) *way {
		return &way{name: name, rtt: rtt, minRTT: rtt, heard: now.Add(-heard), wake: make(chan struct{}, 1)}
	}
	silent := newWay("silent", 200*time.Millisecond, 3500*time.Millisecond)
	silent.pingAt, silent.askedAt = asked, asked
	beside := newWay("beside", 150*time.Millisecond, 4*time.Second)
	fresh := newWay("fresh", 600*time.Millisecond, 100*time.Millisecond)

	d.ways, d.primary = []*way{silent, beside}, silent
	if d.answered() {
		t.Error("a way is said to answer that was not heard of since the other was asked")
	}
	d.ways = append(d.ways, fresh)
	if !d.answered() {
		t.Error("the way that answers is not said to")
	}
	d.mu.Lock()
	d.passOver(silent)
	d.mu.Unlock()
	if d.primary != fresh {
		t.Errorf("the session goes on over the way %q", d.primary.name)
	}
	// Heard of again, the quicker is the better.
	beside.heard = now
	if b := d.best(); b != beside {
		t.Errorf("the best is said to be the way %q", b.name)
	}
	// And with none silent, however long ago it was heard of.
	silent.pingAt, silent.stalled = time.Time{}, false
	beside.heard = now.Add(-9 * time.Second)
	if b := d.best(); b != beside || !d.answered() {
		t.Errorf("with none silent, the best is said to be the way %q", b.name)
	}
}

// A way kept ready beside the one in use waits behind what that has on the line:
// it is not taken for stopped, nor given up, for eight times as long as that one
// takes to answer now, also while that one is a little late itself. On a line
// that is not full it is as it was, and where the one in use may be stopped.
func TestAWayBesideABusyOneIsWaitedFor(t *testing.T) {
	d := newDurable(clientDurable, nil)
	now := time.Now()
	in := &way{name: "in use", began: now.Add(-time.Minute), freeRTT: 140 * time.Millisecond, wake: make(chan struct{}, 1)}
	made := &way{name: "beside", fills: true, ask: 64 << 10, onChoke: func(*way) {}, wake: make(chan struct{}, 1)}
	d.ways, d.primary = []*way{in, made}, in
	for _, c := range []struct {
		what                  string
		takes, upload, silent time.Duration // of the one in use, and what goes on it
		choked, given, behind time.Duration
	}{
		{"the line is free", 140 * time.Millisecond, 0, 0, 2500 * time.Millisecond, 3 * time.Second, 140 * time.Millisecond},
		{"an upload fills it", 140 * time.Millisecond, 1200 * time.Millisecond, 0, 9600 * time.Millisecond, 10800 * time.Millisecond, 1200 * time.Millisecond},
		{"it answers late too", 1200 * time.Millisecond, 0, 0, 9600 * time.Millisecond, 10800 * time.Millisecond, 1200 * time.Millisecond},
		{"the one in use is late", 1200 * time.Millisecond, 0, 2 * time.Second, 16 * time.Second, 18 * time.Second, 2 * time.Second},
		{"the one in use is silent", 1200 * time.Millisecond, 1200 * time.Millisecond, 9 * time.Second, 2500 * time.Millisecond, 3 * time.Second, 0},
	} {
		in.rtt, in.sample, in.heard = c.takes/2, c.takes, now.Add(-c.silent)
		in.flow = flow{}
		if c.upload > 0 {
			for range 3 {
				in.flow.give(1000, true, now.Add(-c.upload))
			}
			in.flow.comes(1000, given{at: now.Add(-c.upload)}, now, now)
		}
		if in.pingAt, in.askedAt = (time.Time{}), (time.Time{}); c.silent > 0 {
			in.pingAt, in.askedAt = in.heard, in.heard
		}
		for _, x := range []struct {
			after           time.Duration
			choked, givenUp bool
		}{
			{c.choked - 100*time.Millisecond, false, false},
			{c.choked + 100*time.Millisecond, true, false},
			{c.given + 100*time.Millisecond, true, true},
		} {
			at := now.Add(-x.after)
			made.began, made.heard, made.pingAt, made.askedAt, made.owedAt = at, at, at, at, at
			d.mu.Lock()
			choked, given := d.choked(made, now), now.Sub(made.askedAt) >= d.quietAfter(made, now)
			d.mu.Unlock()
			if choked != x.choked || given != x.givenUp {
				t.Errorf("%s: silent for %v, it is taken for choked: %v, and to be given up: %v", c.what, x.after, choked, given)
			}
		}
		if p, ok := d.proof(made); !ok || p.Behind.Round(10*time.Millisecond) != c.behind {
			t.Errorf("%s: it is said to wait %v", c.what, p.Behind)
		}
	}
}

// An answer is due on a way since the first of the session's bytes under way on
// it that had none, or since a word last came: not since the last of them went,
// as some more go on a way that has stopped, until there is no room on it.
func TestAnAnswerIsDueSinceTheFirstOfWhatWent(t *testing.T) {
	d := newDurable(clientDurable, nil)
	w := &way{wake: make(chan struct{}, 1)}
	start := time.Now().Add(-10 * time.Second)
	at := func(s float64) time.Time { return start.Add(time.Duration(s * float64(time.Second))) }
	due := func(what string, want time.Time) {
		t.Helper()
		if got := d.dueSince(w); !got.Equal(want) {
			t.Errorf("%s: due since %v, not %v", what, got.Sub(start), want.Sub(start))
		}
	}
	w.heard, w.began = at(0), at(0)
	due("nothing went", time.Time{})
	w.goes(span{0, 1000}, false, true, at(1))
	w.goes(span{1000, 2000}, false, true, at(1.5))
	due("some went, and more", at(1))
	w.has(1000, at(1.6), at(1.6))
	w.heard = at(1.6)
	w.goes(span{2000, 3000}, false, false, at(1.9))
	due("some of it came, and more went", at(1.6))
	w.has(3000, at(2.5), at(2.5))
	w.heard = at(2.5)
	w.goes(span{3000, 4000}, false, false, at(4))
	due("all of it came, and more went later", at(4))
	w.lastPing = at(4.8)
	due("it was asked since", time.Time{})
}

// A way that is made of short connections has the session's bytes as soon as it comes, and
// before any of one connection, however soon that answers: the network was seen to stop those
// after few packets. Not once it is passed over itself.
func TestAWayOfShortConnectionsHasTheBytes(t *testing.T) {
	d := newDurable(clientDurable, nil)
	now := time.Now()
	one := &way{name: "one", rtt: 140 * time.Millisecond, minRTT: 140 * time.Millisecond, heard: now, wake: make(chan struct{}, 1)}
	other := &way{name: "other", rtt: 100 * time.Millisecond, minRTT: 100 * time.Millisecond, heard: now, wake: make(chan struct{}, 1)}
	many := &way{name: "many", short: true, rtt: 600 * time.Millisecond, minRTT: 600 * time.Millisecond, heard: now, wake: make(chan struct{}, 1)}
	d.ways, d.primary = []*way{one, other, many}, one
	d.passOver(one)
	if d.primary != many {
		t.Fatalf("the bytes go on %q, not on the one of short connections", d.primary.name)
	}
	for range 5 {
		now = now.Add(time.Second)
		many.answers(d, now, 600*time.Millisecond)
		other.answers(d, now, 100*time.Millisecond)
	}
	if d.primary != many {
		t.Errorf("the bytes went on to %q, which answers sooner", d.primary.name)
	}
	d.passOver(many)
	if d.primary != other {
		t.Errorf("with that passed over the bytes go on %q", d.primary.name)
	}

	// Nor where another was heard of since: that it was let go may not have been heard.
	left := &way{name: "left", short: true, rtt: 200 * time.Millisecond, minRTT: 200 * time.Millisecond, heard: now.Add(-2 * time.Second), wake: make(chan struct{}, 1)}
	taken := &way{name: "taken", heard: now, wake: make(chan struct{}, 1)}
	gone := &way{name: "gone", heard: now, wake: make(chan struct{}, 1)}
	d.ways, d.primary = []*way{left, gone, taken}, gone
	d.passOver(gone)
	if d.primary != taken {
		t.Errorf("the bytes go on %q, which nothing was heard of for two seconds", d.primary.name)
	}
}
