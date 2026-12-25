// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"time"
)

const (
	// followLeast is the narrowest window follow sets.
	followLeast = 16
	// followRounds is over how many round trips packets must have waited all the time for
	// the window to be made narrower: a client asks more by degrees, and may be about to.
	followRounds = 4
	followIdle   = time.Second
	// followAfter is for how long after a client last asked the server itself a segment is
	// sent again once followResends after it were acknowledged.
	followAfter   = 30 * time.Second
	followResends = 8
)

// windowed is what follow needs of a KCP session.
type windowed interface {
	SetWindowSize(send, receive int)
	SetNoDelay(nodelay, interval, resend, nc int)
	GetSRTT() int32
}

// follow keeps conn's send window, start packets at first, at what the line to the client
// takes, for as long as that asks the server itself: there no resolver says how many
// queries it may ask a second, and it asks as many as the line brings answers to. One
// window for all would be the limit then, not the line: 64 KB each round trip are a quarter
// of 12 Mbit/s at 140 ms. And on a line that carries little it holds what takes seconds to
// go, and whatever else is said meanwhile waits behind it. It ends with ctx.
//
// Where that way ends in the middle of a download, the windowful that is under way goes
// through resolvers, which takes seconds; and as long as that KCP would wait before it sends
// again one of them that is lost there, with all that is after it waiting at the client. So
// for a while then it is sent again once some after it were acknowledged, which it is not
// else: resolvers of different delays put answers out of order.
func follow(ctx context.Context, conn windowed, start int, pace func() (taken, left int, itself bool)) {
	w, last := followed{window: start}, time.Now()
	var asked time.Time // itself, the last time
	resends := 0
	t := time.NewTimer(followIdle)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now, was := time.Now(), w.window
		taken, left, itself := pace()
		trip := min(max(time.Duration(conn.GetSRTT())*time.Millisecond, 50*time.Millisecond), followIdle)
		again := 0
		if itself {
			asked = now
			w.round(taken, left, float64(now.Sub(last))/float64(trip))
		} else {
			w = followed{window: start}
			if !asked.IsZero() && now.Sub(asked) < followAfter {
				again = followResends
			}
		}
		if again != resends {
			resends = again
			conn.SetNoDelay(0, 0, resends, 1)
		}
		if w.window != was {
			conn.SetWindowSize(w.window, kcpMaxWindow)
		}
		last = now
		if taken == 0 {
			trip = followIdle
		}
		t.Reset(trip)
	}
}

// followed is a window that follows what is taken of it. It is wide enough if a packet
// waits for each query that comes, and more of them only wait. So it is made twice as wide
// where as many were taken in a round trip as it lets be under way and a query was left
// with none; and, where more than half of it always waited, twice as wide as the rest.
type followed struct {
	window int
	rounds int // since it last changed, or none waited
	least  int // that waited in those
}

// round tells of so many round trips in which so many packets were taken, and so many
// still waited at the least.
func (f *followed) round(taken, left int, trips float64) {
	switch {
	case taken == 0:
		return
	case left == 0:
		f.rounds = 0
		if float64(taken) >= 0.75*float64(f.window)*trips {
			f.window = min(kcpMaxWindow, 2*f.window)
		}
		return
	}
	if f.rounds++; f.rounds == 1 || left < f.least {
		f.least = left
	}
	if f.rounds >= followRounds {
		if 2*f.least > f.window {
			f.window = min(f.window, max(followLeast, 2*(f.window-f.least)))
		}
		f.rounds = 0
	}
}
