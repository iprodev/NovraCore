// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import (
	"fmt"
	"testing"
	"time"
)

func (l *line) trace(every, from, to time.Duration) {
	var tick func()
	tick = func() {
		if at := l.now - time.Hour; at >= from && at <= to {
			c := l.c
			fmt.Printf("%7.3f %-8s most %6.0f soonest %6v holds %6.0f window %6.0f bunch %6.0f inflight %6d queue %6.0fms full %v flat %d hungry %v stood %v missed %.0f lost %d\n", at.Seconds(), c.mode, c.rates.most()/1000, c.soonest.Round(100*time.Microsecond), c.holds(1), c.window, c.bunches.most(), l.inFlight, max(0, l.free-l.now).Seconds()*1000, c.full, c.flat, c.wasHungry, c.stood, c.missed, l.dropped)
		}
		l.after(every, tick)
	}
	if l.at == nil {
		l.at = map[time.Duration]func(*line){}
	}
	l.at[from] = func(*line) { tick() }
}

func TestTrace(t *testing.T) {
	M := 125000.0
	// A download, then a message now and then for a minute, then a download again.
	sent := 0
	mk := func(chat func(l *line, now time.Duration) bool) *line {
		var l *line
		l = &line{rate: 20 * M, soon: 100 * ms, queue: 20 * M * .4, wants: func(now time.Duration) bool {
			if now < 5*time.Second || now > 65*time.Second {
				return true
			}
			return chat(l, now)
		}}
		return l
	}
	l := mk(func(l *line, now time.Duration) bool {
		if n := int(now / (500 * ms)); n > sent {
			sent = n
			return true
		}
		return false
	})
	l.trace(5*time.Second, 0, 64*time.Second)
	l.run(70 * time.Second)
	fmt.Println("a message now and then", l.seconds)
	next := time.Duration(0)
	l = mk(func(l *line, now time.Duration) bool { // a video: 5 Mbit in pieces of 2 s
		if next == 0 {
			next = now
		}
		if now < next {
			return false
		}
		if l.stream%1000 == 0 {
			next = now + 2*time.Second
			l.stream++
		}
		return true
	})
	l.trace(500*ms, 6*time.Second, 14*time.Second)
	l.run(70 * time.Second)
	fmt.Println("a video", l.seconds)
	var had float64
	at := 5 * time.Second
	l = mk(func(l *line, now time.Duration) bool { // what comes in is 80 % of the line
		had += .8 * 20 * M * (now - at).Seconds()
		at = now
		if had > 100000 {
			had = 100000
		}
		if had >= full {
			had -= full
			return true
		}
		return false
	})
	l.trace(5*time.Second, 6*time.Second, 66*time.Second)
	l.run(70 * time.Second)
	fmt.Println("four fifths", l.seconds)
}
