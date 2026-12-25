// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"math"
	"slices"
	"time"
)

// window is how many queries may be out at once to the tunnel's server itself (self.go):
// as many as the line between brings answers to, which is found as it is used. No one's
// limits are to be kept to there, as a resolver's are; and a line asked for more than it
// carries loses what is over, or keeps it waiting.
//
// It begins at windowStart and doubles each round trip for as long as the answers grow
// with it. Then it is kept a little over what the line was seen to bring within its least
// round trip (windowOver), so that a line that carries more shows it; and at that alone for
// a while, longer each time, where more was lost than is usual on it, or the answers came
// to wait. What a line loses by chance, however little it is asked for, holds nothing back:
// there less comes where less is asked for, and from a line that was full as much does.
//
// A round is a round trip, or as many queries as say something. One in which the window
// was never full says only what the line carries at least.
type window struct {
	size   float64
	steady bool // it no longer doubles

	// base is the least round trip lately, of this windowBase and the one before.
	base, before, least time.Duration
	baseAt              time.Time

	// The round under way. What was asked before lowered says nothing of the window as it
	// is since.
	lowered        time.Time
	from           time.Time
	answered, gone int
	trips          time.Duration
	full           bool

	rates [windowRates]float64 // answers a second, of the last rounds that say so
	at    int
	flat  int     // doublings in a row that brought no more
	usual float64 // the share of queries lost where no more is asked for than comes
	seen  bool    // usual is known

	hold  int // rounds left in which no more is asked for than comes
	holds int // how many those were the last time
	// Of the round that was too much: how much came of it, how much of the best before
	// it, and whether that ended the doubling; and what has come since, asked for less.
	blamed, brought float64
	doubling        bool
	less            int
	lessTook        time.Duration
	lessCame        int
}

const (
	windowStart = 16
	windowLeast = 4
	// windowMost is more than a session over DNS has use for: its data under way fits
	// some seventy answers, or 256 queries.
	windowMost  = 256
	windowOver  = 1.25
	windowRates = 10
	windowBase  = 10 * time.Second
	// A round has windowSays outcomes at least.
	windowSays = 8
	// windowHold is how many rounds no more is asked for once too much was: twice as
	// many each time more was asked for in vain, up to windowHolds.
	windowHold  = 4
	windowHolds = 32
	// windowTells is how many outcomes tell whether less comes where less is asked for.
	windowTells = 48
)

func newWindow() *window { return &window{size: windowStart} }

// room is how many queries may be out at once.
func (w *window) room() int { return int(w.size) }

// filled notes that a query waited for room.
func (w *window) filled() { w.full = true }

// came notes an answer at now, trip after its query, of which the server may have held it
// for so long for want of anything to send; sure is that the trip is that query's, not one of
// a query asked twice.
func (w *window) came(now time.Time, trip, held time.Duration, sure bool) {
	if w.baseAt.IsZero() || now.Sub(w.baseAt) >= windowBase {
		w.before, w.least, w.baseAt = w.least, 0, now
	}
	if sure && (w.least == 0 || trip < w.least) {
		w.least = trip
	}
	if w.base = w.least; w.before > 0 && (w.base == 0 || w.before < w.base) {
		w.base = w.before
	}
	if !sure {
		trip = w.base
	}
	if now.Add(-trip).Before(w.lowered) {
		return
	}
	w.answered++
	w.trips += max(trip-held, w.base)
	w.over(now)
}

// lost notes at now that a query sent at that time came to nothing.
func (w *window) lost(now, sent time.Time) {
	if sent.Before(w.lowered) {
		return
	}
	w.gone++
	w.over(now)
}

// over ends the round if it is over, and sets the window by what it brought.
func (w *window) over(now time.Time) {
	if w.from.IsZero() {
		// The round is counted from its first outcome on.
		w.from, w.answered, w.gone, w.trips = now, 0, 0, 0
		return
	}
	n, took := w.answered+w.gone, now.Sub(w.from)
	if n < windowSays || took < max(w.base, 20*time.Millisecond) || w.full && float64(n) < w.size/2 {
		return
	}
	rate, share, full := float64(w.answered)/took.Seconds(), float64(w.gone)/float64(n), w.full
	waited := time.Duration(0)
	if w.answered > 0 {
		waited = w.trips/time.Duration(w.answered) - w.base
	}
	came := w.answered
	w.from, w.answered, w.gone, w.trips, w.full = now, 0, 0, 0, false

	best := slices.Max(w.rates[:])
	if !full && rate <= best {
		return // it was not asked for more
	}
	if !w.seen {
		// What a line loses is not known from a few queries.
		w.usual, w.seen = min(max(share, 0.05), 0.5), true
	}
	// Chance alone loses more in one round than in another, of few queries the most.
	chance := 2 * math.Sqrt(max(w.usual, 0.05)*(1-min(w.usual, 0.95))/float64(n))
	lossy := share > w.usual+0.1+chance
	waits := waited > max(w.base/2, 100*time.Millisecond) && w.steady || waited > max(w.base, 200*time.Millisecond)
	if full && (lossy || waits) {
		w.brought, w.blamed = max(best, rate), 0
		if lossy && !waits && w.hold == 0 {
			w.blamed = rate
		}
		w.doubling, w.steady, w.flat = !w.steady, true, 0
		w.less, w.lessTook, w.lessCame = 0, 0, 0
		if w.hold == 0 {
			w.holds = min(windowHolds, max(windowHold, 2*w.holds))
			w.hold = w.holds
		} else {
			// It was not asked for more: it carries less than it did, or that was chance.
			w.hold = max(w.hold, windowHold)
		}
		// What came of it is what the line carries.
		w.rates = [windowRates]float64{rate}
		w.at, w.lowered, w.from = 1, now, time.Time{}
		w.set()
		return
	}
	w.rates[w.at%windowRates] = rate
	w.at++
	if w.hold > 0 || !full {
		w.usual += (min(share, 0.5) - w.usual) / 8
	}
	switch {
	case w.hold > 0:
		w.hold--
		w.less, w.lessTook, w.lessCame = w.less+n, w.lessTook+took, w.lessCame+came
		if w.blamed > 0 && w.less >= windowTells {
			if float64(w.lessCame) < 0.92*w.blamed*w.lessTook.Seconds() {
				// Less came: the loss is the line's own.
				w.usual = max(w.usual, 1-float64(w.lessCame)/float64(w.less))
				w.hold, w.holds, w.steady = 0, 0, !w.doubling
				w.rates[w.at%windowRates] = w.brought
				w.at++
			}
			w.blamed = 0
		}
	case !w.steady && full:
		if rate >= 1.2*best {
			w.flat = 0
		} else if w.flat++; w.flat >= 3 {
			w.steady = true
		}
		if !w.steady {
			w.size = min(windowMost, 2*w.size)
		}
	case full && rate >= 1.2*best:
		w.holds = 0 // the line carries more than it did
	}
	if w.steady {
		w.set()
	}
}

// set sets the window by what the line was seen to bring lately.
func (w *window) set() {
	w.size = slices.Max(w.rates[:]) * w.base.Seconds()
	if w.hold == 0 {
		// Those that will be lost by chance take places too.
		w.size = w.size*windowOver/(1-w.usual) + 2
	}
	w.size = min(windowMost, max(windowLeast, w.size))
}
