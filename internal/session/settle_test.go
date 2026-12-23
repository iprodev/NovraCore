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
	d.reconsider()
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
	d.reconsider()
	if d.primary != in {
		t.Error("moved to a way that took 150 ms once and takes a second now")
	}
	was.rtt, was.sample = 200*time.Millisecond, 180*time.Millisecond
	d.reconsider()
	if d.primary != was {
		t.Error("did not move to a way that takes a fifth of the time")
	}
}
