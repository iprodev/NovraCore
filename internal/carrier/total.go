// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"math"
	"sync"
	"time"
)

// The budget of all of a carrier's services together. On many networks
// what limits the DNS way is not one resolver but the line: it lets so
// many of the device's queries a second through, to all services
// together, drops the rest, and when it is asked too much for long blocks
// them all for minutes. Each service's own budget does not see that.
//
// The total starts at totalStart queries a second, or under the rate the
// DNS way died at on the network (DiedNote). While it holds queries back
// it is tried a step higher, totalStep, for a short measure (totalTrial),
// and then set back, while the step's answers come, to where it was asked
// for the last whole measure: a line that blocks all when it was asked
// over its limit for long sees a step over it only so long. If the share
// of the step's queries answered did not fall by more than chance
// (shareFell) from that of the last whole measure (not of a step kept
// before, which may itself have been a little over the limit and lost
// more), the answers grew with them: the step is kept and the next tried;
// if not, the line drops what is over its limit, and the total goes back
// under what was answered, at the share of that measure, and is tried
// again only after totalRetry. Random loss takes as much of a higher step as of a
// lower, so it does not hold the total back. Only a stall of the line
// (pool.stalled), most services silent together, while it was asked at
// the total, halves it.
//
// A line may lose more of the queries with each step, and of none so much more than of the one
// before that it is told from chance: step by step the total came to where two in five were lost,
// for a few answers more (a mobile line in January 2027: 54 answers to 60 queries a second, 70 to
// 115). So where more than totalLoses are lost in a whole measure, it is tried a step lower, for totalLower: if the
// share answered is better there by more than chance, and about as many
// answers come (totalSame), that is kept, and the next lower tried. If not, the line loses them whatever it
// is asked, and the total is as it was; and a step lower is tried again only after totalRetry,
// and twice as long after each that was in vain, up to totalLowMost.
//
// An answer with nothing in it tells that the line let its query through,
// not that the way carries: a measure whose answers brought fewer packets
// than totalBrought a second is no reason to try a step, nor to keep one,
// however many of its queries were answered.
const (
	totalStart = 50
	totalFloor = 10
	totalMax   = 2000
	totalStep  = 1.25
	// A step is kept when the share of its queries answered did not fall
	// by more than chance (shareFell): under a line that drops what is
	// over its limit, the answers do not grow with the queries. A measure
	// in which the queries grew by less than totalNoTry of the step says
	// nothing: they were not there to fill it.
	totalNoTry   = 0.4
	totalBrought = 1
	// After a step that brought nothing, the total goes back to
	// totalBack of the answers a second over the share of queries that
	// were answered at the step below: under the line's limit.
	totalBack    = 0.9
	totalMeasure = 10 * time.Second
	// totalTrial is how long a step higher is asked at: of a line that
	// blocks when it had to drop queries in half the seconds of twenty,
	// a step over its limit takes four, and two in a row, the first a
	// little over and kept by chance, eight.
	totalTrial = 4 * time.Second
	totalRetry = 30 * time.Second
	// How much is lost where a step lower is tried, for how long that is asked at, what share
	// of the answers is to come there, and how long it is at the most until the next.
	totalLoses   = 0.15
	totalLower   = 6 * time.Second
	totalSame    = 0.8
	totalLowMost = 5 * time.Minute
	// totalLowAt is the fewest queries a second of which that is looked at.
	totalLowAt = 15
	// totalLate is how long after a measure its answers are waited for:
	// two round trips, within these bounds.
	totalLateMin = time.Second
	totalLateMax = 5 * time.Second
	// A stall halves the total at most once in totalMeasure, and only
	// one that began while the queries were sent at totalNear of it or
	// more, over the last ten seconds.
	totalHalveEvery = totalMeasure
	totalNear       = 0.8
	// totalBucket is how many seconds of it may be asked at once after a
	// pause: as many as two services' buckets (bucket), which the
	// services were before it.
	totalBucket = 2 * bucket
	// diedAfter is how long a stall lasts that the DNS way is taken to
	// have died in (the client's session is given up on after 25 s);
	// the rate it was sent at is remembered for the network if it was at
	// least half the total, and the total starts at diedStart of it on
	// the network next time.
	diedAfter = 25 * time.Second
	diedStart = 0.7
)

// DiedNote is the key of the ban notes (DNS.Bans) under which the rate
// the DNS way died at on a network is kept: of no service, of the line.
const DiedNote = "*"

// total is the budget of all of a carrier's services together.
type total struct {
	mu       sync.Mutex
	limit    float64
	tokens   float64
	refilled time.Time

	// The measure under way: from start, at limit, its queries sent and
	// answered (by when they were sent), and how many were held back for
	// the total; trying is that it measures a step above base.
	from     time.Time
	sent     int
	answered int
	brought  int // of answered, those that carried the tunnel's packets
	held     int
	spoiled  bool
	trying   bool
	// dur is how long the measure takes queries for: totalMeasure, or
	// totalTrial for a step higher, tried at tryLimit; backed, that the
	// step's time is over and the total set back while its answers come.
	dur      time.Duration
	tryLimit float64
	backed   bool
	// lowering is that a step lower is measured; nextLow, when one may be, and lowWait, how
	// long after the last in vain that is.
	lowering bool
	nextLow  time.Time
	lowWait  time.Duration
	// safe is the last measure the total was asked at for a whole
	// measure, and held queries back in: what each step higher is held
	// to, and the level asked at while a step's answers come.
	safe totalMeasured

	// base is the last measure in which the total held queries back, at
	// its limit then.
	base    totalMeasured
	hasBase bool
	nextTry time.Time

	// The rate it was asked at, by the second, over the last ten.
	secs   [10]int
	secsAt time.Time

	// The stall under way, if stallFrom is set: the rate the queries
	// were sent at and the total when it began; died is the rate noted
	// as the one the way died at, diedAt when.
	stallFrom   time.Time
	stallRate   float64
	stallLimit  float64
	halvedAt    time.Time
	died        float64
	diedAt      time.Time
	diedNoted   bool
	lastChanged string
}

// totalMeasured is a measure of the total: its limit, the queries sent
// and answered a second, and how many seconds it took queries for
// (totalMeasure if not set).
type totalMeasured struct {
	limit, sent, answered, secs float64
}

func (m totalMeasured) seconds() float64 {
	if m.secs > 0 {
		return m.secs
	}
	return totalMeasure.Seconds()
}

func newTotal(notes map[string]BanNote, now time.Time) *total {
	t := &total{limit: totalStart}
	if n, ok := notes[DiedNote]; ok && n.Rate >= rememberAtLeast && now.Sub(n.At) <= BanStale {
		t.limit = min(t.limit, max(totalFloor, diedStart*n.Rate))
		t.died, t.diedAt = n.Rate, n.At
	}
	return t
}

// burst is how many queries its bucket holds; t.mu is held.
func (t *total) burstLocked() float64 { return max(1, t.limit*totalBucket) }

// refillLocked fills the bucket for the time gone by; t.mu is held.
func (t *total) refillLocked(now time.Time) {
	if t.refilled.IsZero() {
		t.tokens = t.burstLocked()
	} else {
		t.tokens = min(t.burstLocked(), t.tokens+now.Sub(t.refilled).Seconds()*t.limit)
	}
	t.refilled = now
}

// wait is how long until the total allows n queries; 0 if it does now.
// held is that a query is held back for it, and is counted once.
func (t *total) wait(now time.Time, n int, held bool) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refillLocked(now)
	if t.tokens >= float64(n) {
		return 0
	}
	if held {
		t.held++
	}
	return time.Duration((float64(n) - t.tokens) / t.limit * float64(time.Second))
}

// take takes n queries out of the total.
func (t *total) take(now time.Time, n int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refillLocked(now)
	t.tokens -= float64(n)
}

// spare takes one query out of the total only if at least half its bucket
// is left after it: for a twin.
func (t *total) spare(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refillLocked(now)
	if t.tokens-1 < t.burstLocked()/2 {
		return false
	}
	t.tokens--
	return true
}

// sentAt counts a query sent at now.
func (t *total) sentAt(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rollLocked(now)
	t.secs[0]++
	if !t.from.IsZero() && !now.Before(t.from) && now.Sub(t.from) < t.dur {
		t.sent++
	}
}

// answeredAt counts the answer, at now, of a query sent at sent: it ends a
// stall. Brought is that it carried the tunnel's packets.
func (t *total) answeredAt(sent, now time.Time, brought bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.from.IsZero() && !sent.Before(t.from) && sent.Sub(t.from) < t.dur {
		t.answered++
		if brought {
			t.brought++
		}
	}
	t.stallFrom = time.Time{}
}

// rollLocked moves the seconds on to now; t.mu is held.
func (t *total) rollLocked(now time.Time) {
	if t.secsAt.IsZero() {
		t.secsAt = now
	}
	for n := 0; now.Sub(t.secsAt) >= time.Second && n < len(t.secs); n++ {
		copy(t.secs[1:], t.secs[:len(t.secs)-1])
		t.secs[0] = 0
		t.secsAt = t.secsAt.Add(time.Second)
	}
	if now.Sub(t.secsAt) >= time.Second {
		t.secs = [10]int{}
		t.secsAt = now
	}
}

// rateLocked is the queries a second sent over the last ten seconds; t.mu
// is held.
func (t *total) rateLocked(now time.Time) float64 {
	t.rollLocked(now)
	n := 0
	for _, c := range t.secs[1:] {
		n += c
	}
	return float64(n) / float64(len(t.secs)-1)
}

// startLocked begins a measure at now at the total's limit; t.mu is held.
func (t *total) startLocked(now time.Time, trying bool) {
	t.from, t.sent, t.answered, t.brought, t.held, t.spoiled, t.trying, t.backed, t.lowering = now, 0, 0, 0, 0, false, trying, false, false
	t.dur = totalMeasure
	if trying {
		t.dur = totalTrial
	}
}

// tryLocked tries limit, a step higher, from now; t.mu is held.
func (t *total) tryLocked(now time.Time, limit float64, why string) {
	t.setLocked(limit, why)
	t.tryLimit = t.limit
	t.startLocked(now, true)
}

// lowerLocked tries a step lower than what m was asked at, from now; t.mu is held.
func (t *total) lowerLocked(now time.Time, m totalMeasured) {
	t.base, t.hasBase, t.safe = m, true, m
	t.setLocked(min(t.limit, m.sent)/totalStep, "many are lost: trying a step lower")
	t.tryLimit = t.limit
	t.startLocked(now, false)
	t.dur, t.lowering = totalLower, true
}

// heldToLocked is what a step higher's share answered is held to: the
// last whole measure, not a step kept before it, which may itself have
// been a little over a line's limit and lost more; t.mu is held.
func (t *total) heldToLocked() totalMeasured {
	if t.safe.sent > 0 && t.safe.answered > 0 {
		return t.safe
	}
	return t.base
}

// backLocked is the level asked at while a step's answers come: that of
// the last whole measure, not a step kept before it; t.mu is held.
func (t *total) backLocked() float64 {
	if t.safe.limit > 0 {
		return min(t.base.limit, t.safe.limit)
	}
	return t.base.limit
}

// setLocked sets the total's limit; t.mu is held.
func (t *total) setLocked(limit float64, why string) {
	limit = min(totalMax, max(totalFloor, limit))
	if limit != t.limit {
		t.lastChanged = why
	}
	t.limit = limit
	t.tokens = min(t.tokens, t.burstLocked())
}

// tick moves the total on, at now: stalled is that the line is seen
// stalled, srtt the services' round trip. It returns a change of its
// limit to log, if any: why, and the limit before and after.
func (t *total) tick(now time.Time, stalled bool, srtt time.Duration) (why string, was, is float64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	was = t.limit
	t.lastChanged = ""
	if stalled {
		if t.stallFrom.IsZero() {
			t.stallFrom, t.stallRate, t.stallLimit, t.diedNoted = now, t.rateLocked(now), t.limit, false
			// A line that stalls while it was asked at the budget may
			// be one that answers so a rate over its limit; one asked
			// well under says nothing of the rate.
			if now.Sub(t.halvedAt) >= totalHalveEvery && t.stallRate >= totalNear*t.limit {
				t.halvedAt = now
				t.setLocked(t.limit/2, "the line stalled while asked at the budget")
				t.nextTry = now.Add(totalRetry)
			}
		}
		t.spoiled = true
		if !t.diedNoted && now.Sub(t.stallFrom) >= diedAfter {
			t.diedNoted = true
			if t.stallRate >= rememberAtLeast && t.stallRate >= t.stallLimit/2 {
				t.died, t.diedAt = t.stallRate, now
				t.lastChanged = "the DNS way died: noted for the network"
			}
		}
	}
	if t.from.IsZero() {
		t.startLocked(now, false)
		return t.lastChanged, was, t.limit
	}
	if t.trying && !t.backed && now.Sub(t.from) >= t.dur {
		// The step's time is over: back to the step below while its
		// answers come.
		t.backed = true
		t.setLocked(t.backLocked(), "")
	}
	late := min(totalLateMax, max(totalLateMin, 2*srtt))
	if now.Sub(t.from) < t.dur+late {
		return t.lastChanged, was, t.limit
	}
	if t.spoiled || !t.stallFrom.IsZero() {
		if t.trying {
			t.setLocked(t.backLocked(), "")
		} else if t.lowering {
			t.setLocked(t.base.limit, "")
		}
		t.startLocked(now, false)
		return t.lastChanged, was, t.limit
	}
	secs := t.dur.Seconds()
	carries := float64(t.brought) >= totalBrought*secs
	m := totalMeasured{limit: t.limit, sent: float64(t.sent) / secs, answered: float64(t.answered) / secs, secs: secs}
	if t.trying {
		m.limit = t.tryLimit
	}
	many := carries && m.sent >= totalLowAt && m.answered < (1-totalLoses)*m.sent
	switch {
	case t.lowering:
		if m.sent < totalNoTry*t.tryLimit || !carries || m.answered < totalSame*t.base.answered || !shareFell(m, t.base) {
			t.lowWait = min(max(2*t.lowWait, totalRetry), totalLowMost)
			t.nextLow = now.Add(t.lowWait)
			t.setLocked(t.base.limit, "as many are lost a step lower")
			break
		}
		t.lowWait, t.nextLow, t.nextTry = 0, now, now.Add(totalRetry)
		t.lastChanged = "fewer are lost a step lower"
		if many {
			t.lowerLocked(now, m)
			return t.lastChanged, was, t.limit
		}
		t.base, t.hasBase, t.safe = m, true, m
	case !t.trying && many && !now.Before(t.nextLow):
		t.lowerLocked(now, m)
		return t.lastChanged, was, t.limit
	case t.trying && t.hasBase && t.base.sent > 0 && t.base.answered > 0:
		grewSent := m.sent/t.base.sent - 1
		switch {
		case grewSent < totalNoTry*(totalStep-1) || !carries:
			// The queries did not fill the step, or their answers came
			// back empty: it says nothing, and the last step kept is
			// what they need.
			t.hasBase = false
			t.setLocked(t.base.limit, "")
		case !shareFell(t.heldToLocked(), m):
			t.base, t.hasBase = m, t.held > 0
			if !t.hasBase {
				break
			}
			t.tryLocked(now, m.limit*totalStep, "a step higher brought more answers")
			return t.lastChanged, was, t.limit
		default:
			held := t.heldToLocked()
			share := held.answered / held.sent
			t.setLocked(min(t.base.limit, totalBack*m.answered/share), "a step higher brought no more answers")
			t.hasBase = false
			t.nextTry = now.Add(totalRetry)
		}
	case t.held > 0 && carries:
		t.base, t.hasBase, t.safe = m, true, m
		if !now.Before(t.nextTry) {
			t.tryLocked(now, t.limit*totalStep, "trying a step higher")
			return t.lastChanged, was, t.limit
		}
	}
	t.startLocked(now, false)
	return t.lastChanged, was, t.limit
}

// shareFell reports whether the share of the queries answered at a step
// fell from the step below by more than chance explains: the line drops
// what is over its limit, a little of the step or all of it. A step a
// little over the limit, kept, is a line dropping some queries every
// second, which a line that blocks on that is blocking for. Chance is three
// standard errors of the difference, and a hundredth more.
func shareFell(base, step totalMeasured) bool {
	nb, ns := base.sent*base.seconds(), step.sent*step.seconds()
	if nb < 1 || ns < 1 {
		return false
	}
	pb, ps := base.answered/base.sent, step.answered/step.sent
	p := (pb*nb + ps*ns) / (nb + ns)
	se := math.Sqrt(max(p*(1-p), 0) * (1/nb + 1/ns))
	return pb-ps > 3*se+0.01
}

// diedNote is the rate the DNS way died at on the network, and when, if
// that is known and worth keeping.
func (t *total) diedNote() (BanNote, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.died < rememberAtLeast {
		return BanNote{}, false
	}
	return BanNote{Rate: t.died, At: t.diedAt}, true
}

// TotalStats is what the total is at.
type TotalStats struct {
	Limit float64 // queries a second
	Rate  float64 // queries a second sent over the last ten seconds
}

func (t *total) stats(now time.Time) TotalStats {
	t.mu.Lock()
	defer t.mu.Unlock()
	return TotalStats{Limit: t.limit, Rate: t.rateLocked(now)}
}
