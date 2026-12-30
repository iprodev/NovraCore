// SPDX-License-Identifier: AGPL-3.0-or-later

// Package awake tells whether the machine slept, and when it woke.
//
// A phone that nobody uses sleeps most of the time, and a laptop once it is shut. The clock a
// program measures time by stands still meanwhile, on Android and Linux as on Apple's systems,
// and its timers with it: to the program no time has passed. To the far end of its connections
// it has: a server gives one up on which it hears nothing for a minute, and a NAT forgets it.
// Such a one is silent once the machine is awake, and the network did nothing to it. The clock
// on the wall goes on, and tells: where it went on for longer than the program's own, the
// machine slept.
package awake

import (
	"sync"
	"time"
)

// Nap is the least by which the clock on the wall goes on for longer than the program's own to
// say that the machine slept. Less than that it may be when it is set right.
const Nap = 5 * time.Second

// moment is for how long after the machine woke a word that comes on a connection may be one of
// before it slept: what had come by then is read only now. It says nothing of whether the
// connection is there still.
const moment = 3 * time.Second

// Slept is for how long the machine slept from one time to another, each had from time.Now.
func Slept(from, to time.Time) time.Duration {
	return to.Round(0).Sub(from.Round(0)) - to.Sub(from)
}

// seen is what this program saw of its machine: when it last looked, when it first saw it awake
// again, and for how long it had slept then.
var seen struct {
	sync.Mutex
	looked, woke time.Time
	slept        time.Duration
}

// Since is since when the machine is awake, as far as is known now, and for how long it had
// slept: it woke then or before, since this was last asked. A zero time where it did not sleep.
func Since(now time.Time) (woke time.Time, slept time.Duration) {
	seen.Lock()
	defer seen.Unlock()
	switch {
	case seen.looked.IsZero():
		seen.looked = now
	case now.Before(seen.looked):
		// Another asked meanwhile.
	default:
		if d := Slept(seen.looked, now); d >= Nap {
			seen.woke, seen.slept = now, d
		}
		seen.looked = now
	}
	return seen.woke, seen.slept
}

// Through is for how long the machine slept since a word last came, at heard, on a connection
// made at made; 0 where it did not, nor where the connection is not known (a zero made). It is
// told by when the machine woke, and not by heard alone: what came before it slept is heard once
// it is awake.
func Through(made, heard, now time.Time) time.Duration {
	woke, slept := Since(now)
	if made.IsZero() || !made.Before(woke) || heard.Sub(woke) >= moment {
		slept = 0
	}
	if d := Slept(heard, now); d >= Nap {
		slept = max(slept, d)
	}
	return slept
}

// Pretend is for tests: the machine is seen to have slept for d, and to have woken now; for 0,
// never to have slept.
func Pretend(d time.Duration) {
	seen.Lock()
	defer seen.Unlock()
	now := time.Now()
	if seen.looked, seen.woke, seen.slept = now, now, d; d == 0 {
		seen.woke = time.Time{}
	}
}
