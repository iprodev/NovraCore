// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"math"
	"time"
)

// window is how many queries may be out at once to the tunnel's server itself (itself.go):
// as many as the line between brings answers to, which is found as it is used. No one's
// limits are to be kept to there, as a resolver's are; and a line asked for more than it
// carries loses what is over, or keeps it waiting.
//
// It begins at windowStart and doubles each round trip for as long as more is answered each
// time, and the answers do not come to wait. Then it stays as it is for some round trips, by
// which it is known how much comes, and is a quarter wider on trial: if more comes, that is
// kept, and more tried at once; if not, it is as it was, and the next trial later. So
// neither what a line loses by chance, however little it is asked for, holds it back, nor
// that one answer takes longer than another, as on a phone's: only whether more comes
// counts. Where queries are lost, one with fewer goes before each such trial: if as many
// answers come, the rest were asked for nothing, as on a line that drops what is over so
// many a second.
//
// Where the line carries less than it did, it is seen by what is lost over the usual, or by
// all the answers of two round trips waiting: then it goes back to what came, or by those
// that waited.
//
// A round trip is from one moment to the first answer to a query sent after it. One in which
// the window was never full says nothing of how wide it should be.
type window struct {
	size float64
	base lowest // how long a query takes that does not wait

	// What came since the window is as it is, or was last looked at: of whole round trips,
	// and of the one under way, from then on. The first one after a change (skips) still
	// shows the window as it was.
	changed      time.Time
	from         time.Time
	skips        bool
	whole, under count
	full         bool

	usual  float64 // the share of queries lost
	seen   bool    // usual is known
	waited int     // for how many round trips in a row all the answers have

	doing windowDoing
	rate  float64 // answers a second at this size; doubling, the most until now
	flat  int     // doublings in a row that brought no more
	hold  int     // round trips until the next trial
	holds int     // how many those were the last time
	trial float64 // so many times wider it is on trial, or narrower
	fewer bool    // the next trial is with fewer
}

// count is what came of queries over some time.
type count struct {
	trips          int
	took           time.Duration
	answered, gone int
	quickest       time.Duration
}

func (c *count) add(o count) {
	c.trips, c.took = c.trips+o.trips, c.took+o.took
	c.answered, c.gone = c.answered+o.answered, c.gone+o.gone
	if o.quickest > 0 && (c.quickest == 0 || o.quickest < c.quickest) {
		c.quickest = o.quickest
	}
}

type windowDoing int

const (
	windowDoubles windowDoing = iota
	windowHolds
	windowTries
)

const (
	windowStart = 16
	windowLeast = 4
	// windowMost is about as many answers as a session over DNS has under way at most.
	windowMost = 256
	windowBase = 20 * time.Second
	// It is looked at after windowSays outcomes at least; on trial, windowTells, and
	// windowTrips round trips.
	windowSays  = 8
	windowTells = 24
	windowTrips = 2
	// The first trial is after windowRounds round trips, and each one after a trial in vain
	// after twice as many, up to windowLongest.
	windowRounds  = 4
	windowLongest = 32
	// windowTrial is how much wider it is on trial, and windowTrials at most, after some
	// that were not in vain. More comes where it is windowGain of that.
	windowTrial  = 1.25
	windowTrials = 2.0
	windowGain   = 0.4
	// windowLoses is what share of the queries is lost where fewer are tried too.
	windowLoses = 0.03
	// windowWait is how long all the answers may wait, or half a round trip.
	windowWait = 100 * time.Millisecond
)

func newWindow() *window { return &window{size: windowStart} }

// lowest is the least of what it was told in this windowBase and the one before.
type lowest struct {
	at            time.Time
	now, before   time.Duration
	time.Duration // 0 until it was told something
}

func (l *lowest) told(d time.Duration, now time.Time) {
	if l.at.IsZero() || now.Sub(l.at) >= windowBase {
		l.before, l.now, l.at = l.now, 0, now
	}
	if l.now == 0 || d < l.now {
		l.now = d
	}
	if l.Duration = l.now; l.before > 0 && l.before < l.now {
		l.Duration = l.before
	}
}

// room is how many queries may be out at once.
func (w *window) room() int { return int(w.size) }

// filled notes that a query waited for room.
func (w *window) filled() { w.full = true }

// came notes an answer at now to a query sent at that time, which the server may have held
// for so long for want of anything to send; sure is that it is the answer to that one, not to
// the same asked before.
func (w *window) came(now, sent time.Time, held time.Duration, sure bool) {
	trip := now.Sub(sent)
	if sure {
		w.base.told(trip, now)
		if trip = max(trip-held, w.base.Duration); w.under.quickest == 0 || trip < w.under.quickest {
			w.under.quickest = trip
		}
	}
	w.under.answered++
	switch {
	case w.from.IsZero():
		w.begin(now)
	case sure && !sent.Before(w.from):
		w.under.trips, w.under.took = 1, now.Sub(w.from)
		if !w.skips {
			w.whole.add(w.under)
		}
		w.under, w.from, w.skips = count{}, now, false
		w.look(now)
	}
}

// lost notes that a query sent at that time came to nothing.
func (w *window) lost(sent time.Time) {
	if !sent.Before(w.changed) {
		w.under.gone++
	}
}

// begin counts anew from now on.
func (w *window) begin(now time.Time) {
	w.from, w.whole, w.under, w.full = now, count{}, count{}, false
}

// look sets the window by what came, if that says enough.
func (w *window) look(now time.Time) {
	c, n := w.whole, w.whole.answered+w.whole.gone
	if tries := w.doing == windowTries; n < windowSays || tries && (n < windowTells || c.trips < windowTrips) {
		return
	}
	full, was := w.full, w.size
	w.whole, w.full = count{}, false
	share, rate := float64(c.gone)/float64(n), float64(c.answered)/c.took.Seconds()

	if !w.seen {
		// What a line loses is not known from a few queries.
		w.usual, w.seen = min(max(share, 0.05), 0.5), true
	}
	// Chance alone loses more of some queries than of others, of few the most.
	chance := 2 * math.Sqrt(max(w.usual, 0.05)*(1-min(w.usual, 0.95))/float64(n))
	loses := share > w.usual+0.1+chance
	if !full || w.doing == windowHolds {
		w.usual += (min(share, 0.5) - w.usual) / 8
	}
	if !full {
		return
	}
	waited := max(c.quickest-w.base.Duration, 0)
	if waited > max(w.base.Duration/2, windowWait) {
		w.waited += c.trips
	} else {
		w.waited = 0
	}
	// In one alone they do where the line stood still for a moment.
	waits := w.waited >= 2

	switch {
	case w.doing == windowDoubles:
		if rate >= 1.2*w.rate {
			w.flat = 0
		} else {
			w.flat++
		}
		w.rate = max(w.rate, rate)
		if w.flat < 2 && !loses && waited <= max(w.base.Duration/4, 40*time.Millisecond) {
			w.size = min(windowMost, 2*w.size)
			return
		}
		w.size /= float64(int(1) << w.flat)
		w.rest(windowRounds)
		w.rate = 0
	case w.doing == windowTries && w.trial < 1:
		if rate >= (1-windowGain*(1-w.trial))*w.rate {
			// As much comes, asked for less.
			w.rate, w.holds = rate, 0
			w.try(w.trial)
			break
		}
		w.size /= w.trial
		w.doing, w.hold = windowHolds, windowRounds // and then one with more
	case w.doing == windowTries:
		if !waits && rate >= (1+windowGain*(w.trial-1))*w.rate {
			// Going on from there.
			w.rate, w.holds = rate, 0
			w.try(min(windowTrials, 1+1.5*(w.trial-1)))
			break
		}
		w.size /= w.trial
		w.rest(min(windowLongest, max(windowRounds, 2*w.holds)))
	default:
		if w.rate == 0 {
			w.rate = rate
		}
		w.rate += (rate - w.rate) / 4
		if w.hold -= c.trips; w.hold <= 0 {
			if w.fewer = !w.fewer && w.usual > windowLoses; w.fewer {
				w.try(1 / windowTrial)
			} else {
				w.try(windowTrial)
			}
		}
	}
	// Whatever it does, it goes back where the line is asked for too much.
	if waits || loses {
		back := was * (1 - share)
		if waits {
			back = was - rate*waited.Seconds()
		}
		if w.size = min(w.size, back); w.doing == windowTries {
			w.rest(windowRounds)
		}
		w.rate, w.waited = 0, 0
	}
	if w.size = min(windowMost, max(windowLeast, w.size)); w.size != was {
		w.changed, w.skips = now, true
		w.begin(now)
	}
}

// rest has it stay as it is for so many round trips.
func (w *window) rest(trips int) {
	w.doing, w.hold, w.holds = windowHolds, trips, trips
}

// try has it be so much wider on trial, or narrower.
func (w *window) try(by float64) {
	if by > 1 && w.size >= windowMost || by < 1 && w.size <= windowLeast {
		w.rest(windowRounds)
		return
	}
	if by > 1 {
		by = max(by, 1+1/w.size)
	}
	w.doing, w.trial = windowTries, by
	w.size *= w.trial
}
