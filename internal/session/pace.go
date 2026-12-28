// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"os"
	"strconv"
	"time"
)

// How much waits below the session.
//
// What a way was given and its far end has not yet had waits in the system's
// buffers, in a CDN's requests, and in the network's own queues, in the order it
// was given: nothing overtakes it there, no ping, and no request of an
// application's. On a line that carries 90 KB a second up, the 4 MiB a way may
// have under way are 45 seconds of it, and a way that carried them well was
// taken for one that the network had stopped. So a client gives a way about as
// much as it carries in a second (durableConfig.queued), as it is found to: by
// how much the far end has had of what it was given, and in what time. On a line
// so quick that this is more than a way may have under way at all, nothing
// changes.

var roomFirst = int(simF("NOVRA_SIMFIRST", 16)) << 10

const (
	// roomFirst is what a way has under way before it is known how quick it
	// is; and roomLeast, the least it ever has: some seconds of the slowest
	// line, and as much as leaves a way that is found too slow, once, room to
	// show how quick it is.
	roomLeast = 8 << 10
	// paceSpan is how long the quickest a way was found to be stands: for the
	// span it was found in, and the next.
	paceSpan = 2 * time.Second
)

// flow is what is under way somewhere, and how quickly it comes through. It is
// told what goes in (give) and what is known to have come out (comes).
type flow struct {
	sim *simSet
	// under is how many bytes are under way, came how many have come in all,
	// cameAt when that last grew, by the far end's clock, and wentAt when what
	// came last had gone in.
	under          int
	came           uint64
	cameAt, wentAt time.Time
	// quick is how quick it is, in bytes a second, over about the last round trip.
	quick float64
	// full: it was found so while there was more to go in than went; what was
	// found before says only how quick the flow is at the least.
	full bool
	// took is how long what came last took until that was known here; of that,
	// queued is what it waited for this flow's own, as far as is known: what it
	// took to come by the far end's clock, less the least it took so (least).
	took, queued time.Duration
	least        time.Duration
	leastAt      time.Time // when it was last seen to be so
	knownAt      time.Time // when it was last known that something came
	// path is what the way there and back takes with nothing waiting at either end: what the
	// first of it took, and by how much least changed since.
	path time.Duration
	// low: little goes in, so that the queue is gone and least shows; lowAt, since when.
	low   bool
	lowAt time.Time
	lows  int
	// lately is the least of what took to come there since latelyAt, a round trip or two.
	lately   time.Duration
	latelyAt time.Time
	// most is the quickest it was in this span of ten seconds and the one before.
	most   [2]float64
	mostAt time.Time
}

// given says how a flow stood when something went into it.
type given struct {
	at, cameAt, wentAt time.Time
	came               uint64
	// more: there was more to go in than went, so that how quickly it comes
	// through is how quick the flow is.
	more bool
	// low: it went in as the flow was low.
	low bool
}

// give notes that n bytes go in now, more of them waiting or not.
func (f *flow) give(n int, more bool, now time.Time) given {
	if f.sim == nil {
		f.sim = simC
	}
	if f.under <= 0 {
		f.under, f.cameAt, f.wentAt = 0, time.Time{}, now
	}
	f.under += n
	return given{at: now, cameAt: f.cameAt, wentAt: f.wentAt, came: f.came, more: more, low: f.low}
}

// comes notes that n bytes have come out by at, by the clock of whoever says so, which went
// in as g says or before; it is known now.
func (f *flow) comes(n int, g given, at, now time.Time) {
	if f.sim == nil {
		f.sim = simC
	}
	if n <= 0 {
		return
	}
	f.under = max(f.under-n, 0)
	f.came += uint64(n)
	f.took, f.knownAt = max(now.Sub(g.at), time.Millisecond), now
	f.nears(at.Sub(g.at), g, now)
	// What came since it went in, in the time that took, or that it took to go
	// in where that is longer: much of it may have come before, unknown, behind
	// something that was lost.
	in := f.took
	if !g.cameAt.IsZero() {
		in = at.Sub(g.cameAt)
	}
	r := float64(f.came-g.came) / max(in, g.at.Sub(g.wentAt), time.Millisecond).Seconds()
	f.wentAt = g.at
	if at.After(f.cameAt) {
		f.cameAt = at
	}
	switch {
	case !g.more, f.sim.empty > 0 && f.full && (g.low || f.sim.empty == 1 && at.Sub(g.at) < f.least+leastNear):
		f.quick = max(f.quick, r) // it says only how little went in
	case !f.full:
		f.full, f.quick = true, max(f.quick, r)
	default:
		r = min(max(r, f.quick/2), 4*f.quick)
		gain := f.sim.gain
		if r < f.quick {
			gain = f.sim.down
		}
		f.quick += (r - f.quick) * min(float64(n)/max(float64(f.came-g.came), 1)*gain, 1)
	}
}

// aim is how long what goes in is to wait for what went in before it.
func (f *flow) aim(d, rest time.Duration) time.Duration {
	a := time.Duration(f.sim.aim * float64(d))
	if f.sim.total > 0 {
		a = max(a, time.Duration(f.sim.total*float64(d))-rest)
	}
	if f.sim.path > 0 {
		a = max(a, time.Duration(f.sim.path*float64(f.path)))
	}
	if f.sim.doubles > 0 && f.queued < leastNear && !f.leastAt.IsZero() {
		a = max(a, time.Duration(f.sim.doubles*float64(rest)))
	}
	return a
}

func simF(name string, or float64) float64 {
	if n, err := strconv.ParseFloat(os.Getenv(name), 64); err == nil {
		return n
	}
	return or
}

// simSet are what a try goes by, of each end.
type simSet struct {
	aim, late, total, gain, down, span, lately, grown, low, path, latePath, empty, doubles, falls float64
}

func simOf(side string) *simSet {
	aim, late := 0.5, 0.5
	if side == "C" {
		aim, late = 0.1, 0.1
	}
	f := func(name string, or float64) float64 {
		return simF("NOVRA_SIM"+side+"_"+name, simF("NOVRA_SIM"+name, or))
	}
	return &simSet{aim: f("AIM", aim), late: f("LATE", late), total: f("TOTAL", 1), gain: f("GAIN", 1), down: f("DOWN", 1), span: f("SPAN", 60), lately: f("LATELY", 2), grown: f("GROWN", 2), low: f("LOW", 0.75), path: f("PATH", 0), latePath: f("LATEPATH", 1), empty: f("EMPTY", 2), doubles: f("DOUBLES", 0), falls: f("FALLS", 0.5)}
}

var simC, simS = simOf("C"), simOf("S")

// more is in how long there is room for n more bytes though nothing is heard until then; 0
// where that is not to be waited for.
func (f *flow) more(n, room int) time.Duration {
	r, known := f.rate()
	if f.sim.late == 0 || !known || r <= 0 || f.low || f.under < room {
		return 0
	}
	return time.Duration(float64(f.under-room+n) / r * 1e9)
}

// nears notes that what went in as g says took there to come.
func (f *flow) nears(there time.Duration, g given, now time.Time) {
	d, least := time.Second, f.least
	if f.leastAt.IsZero() {
		f.path, least = f.took, there
	}
	switch {
	case f.leastAt.IsZero(), f.low && g.low:
		f.least, f.leastAt, f.low = there, now, false
	case there < f.least+leastNear:
		f.least, f.leastAt = min(f.least, there), now
		f.low = false
	}
	f.queued = min(max(there-f.least, 0), f.took)
	f.path = min(max(f.path+f.least-least, 0), f.took)
	if f.full && f.quick > f.most[0] {
		f.most[0] = f.quick
	}
	if now.Sub(f.mostAt) >= mostSpan {
		f.most[1], f.most[0], f.mostAt = f.most[0], f.quick, now
	}
	if f.latelyAt.IsZero() || f.low {
		f.lately, f.latelyAt = there, now
	}
	f.lately = min(f.lately, there)
	if f.low || !g.more {
		return
	}
	stale := now.Sub(f.leastAt).Seconds() >= f.sim.span
	if now.Sub(f.latelyAt).Seconds() >= max(f.sim.lately*f.took.Seconds(), 1) {
		stale = stale || (f.lately-f.least).Seconds() > f.sim.grown*f.aim(d, f.took-f.queued).Seconds()
		f.lately, f.latelyAt = there, now
	}
	stale = stale || f.quick < max(f.most[0], f.most[1])*f.sim.falls && f.queued.Seconds() >= 0.4 && now.Sub(f.leastAt) >= 2*f.took
	if stale {
		f.low, f.lowAt = true, now
		f.most = [2]float64{}
		f.lows++
	}
}

const mostSpan = 10 * time.Second

const (
	leastNear = 50 * time.Millisecond
)

// drop forgets what is under way: it is not to come any more.
func (f *flow) drop() { f.under, f.low = 0, false }

// rate is how quick the flow is, in bytes a second, or, where that is not known,
// how quick at the least, perhaps 0.
func (f *flow) rate() (r float64, known bool) { return f.quick, f.full }

// takes is how long what goes in takes to come out now; 0 where nothing went in
// lately.
func (f *flow) takes(now time.Time) time.Duration {
	if f.under <= 0 && now.Sub(f.wentAt) > 2*f.took {
		return 0
	}
	return f.took
}

// room is how many bytes may be under way for the flow to have about as many as
// come through in d, or in half that and what it takes besides its own queue, where that
// is longer; most at the most.
func (f *flow) room(d time.Duration, most int, now time.Time) int {
	if f.sim == nil {
		f.sim = simC
	}
	r, known := f.rate()
	rest := f.took - f.queued
	t := rest + f.aim(d, rest)
	switch {
	case f.low:
		t = max(time.Duration(f.sim.low*float64(rest)), d/8)
	default:
		if late := now.Sub(f.knownAt); f.sim.late > 0 && !f.knownAt.IsZero() {
			t += min(late, max(time.Duration(f.sim.late*float64(d)), time.Duration(f.sim.latePath*float64(f.path))))
		}
	}
	n := r * t.Seconds()
	if n >= float64(most) {
		return most
	}
	if !known {
		return min(max(int(n), roomFirst), most)
	}
	return min(max(int(n), roomLeast), most)
}

// roomOn is how many bytes w may have under way. Under mu.
func (d *durable) roomOn(w *way, now time.Time) int {
	if w.short {
		return shortWindow
	}
	if d.cfg.queued <= 0 || w.last {
		return d.cfg.wayWindow
	}
	return w.flow.room(d.cfg.queued, d.cfg.wayWindow, now)
}

// step is how many bytes go on a way at a time that may have room under way: a
// part of that, so that there is not much more.
func step(room int) int {
	return min(max(room/8, dnsTurn), dataChunk)
}

// sent is some of the session's bytes that went on a way: from the place put on
// it, as given says.
type sent struct {
	span
	given
	put uint64
	// came: they are known to have come, though not in the session's order.
	came bool
}

// goes notes that s goes on w now, more waiting or not. Under mu.
func (w *way) goes(s span, more bool, now time.Time) {
	n := int(s.to - s.from)
	if w.inflightLen == 0 {
		w.progress = now
	}
	w.put += uint64(n)
	w.inflight = append(w.inflight, sent{span: s, given: w.flow.give(n, more, now), put: w.put})
	w.inflightLen += n
	w.used(now)
}

// has takes from what is under way on w what the far end has, all below has.
// What was put on w before any of it has come too, in whatever place. Under mu.
func (w *way) has(has uint64, at, now time.Time) {
	var put uint64
	for _, s := range w.inflight {
		if s.from < has {
			put = s.put // they are in the order they were put on it
		}
	}
	if put == 0 {
		return
	}
	came, last, kept := 0, given{}, w.inflight[:0]
	for _, s := range w.inflight {
		n := int(s.to - s.from)
		if s.to > has && s.from < has {
			n = int(has - s.from)
		}
		if !s.came && (s.from < has || s.put < put) {
			came, last = came+n, s.given
			s.came = s.from >= has
		}
		if s.from < has {
			w.inflightLen -= n
			s.from = has
		}
		if s.to > has {
			kept = append(kept, s)
		}
	}
	if w.inflight = kept; len(kept) == 0 {
		w.inflight = nil
	}
	w.progress, w.arrived = now, now
	w.flow.comes(came, last, at, now)
}

// beyond reports whether all that is not known to have come on w is of beyond
// place at in the session. Under mu.
func (w *way) beyond(at uint64) bool {
	for _, s := range w.inflight {
		if !s.came && s.from <= at {
			return false
		}
	}
	return len(w.inflight) > 0
}

// passed notes that all that was put on w up to put has come: what follows it
// on the way did. Under mu.
func (w *way) passed(put uint64, at, now time.Time) {
	came, last := 0, given{}
	for i := range w.inflight {
		s := &w.inflight[i]
		if s.put > put {
			break
		}
		if !s.came {
			s.came = true
			came, last = came+int(s.to-s.from), s.given
		}
	}
	w.flow.comes(came, last, at, now)
}

// spans are what is under way on w, by its place in the session, and it is no
// more: it goes on another, or again. Under mu.
func (w *way) spans() []span {
	out := make([]span, 0, len(w.inflight))
	for _, s := range w.inflight {
		out = append(out, s.span)
	}
	w.inflight, w.inflightLen = nil, 0
	w.flow.drop()
	return out
}

// Whether the network stopped a way.
//
// A way over which nothing is said though an answer is due may be stopped by the
// network, or slow: what was asked waits behind what was given before it. What
// comes on its connection tells: of those a network had stopped, none to four
// packets came in the 25 seconds after the last word; of those that carried an
// upload over a slow line, over a hundred in five. One that is let bring a few
// bytes now and then is stopped as well.
const (
	// strays is how much a connection that the network stopped may bring yet
	// (wire.Meter.Taken): four packets. movesLeast is what one that is only
	// slow carries in a second, at the least.
	strays     = 2000
	movesLeast = 4 << 10
	// lookAfter is how long after the last word it is counted from: what came
	// with that has come by then. lookEvery is how often it is looked at then,
	// while a word is due.
	lookAfter = 300 * time.Millisecond
	lookEvery = 100 * time.Millisecond
)

// look sees whether w's connection carries while nothing is said over it. Under
// mu.
func (w *way) look(now time.Time) {
	if w.meter == nil || now.Sub(w.heard) < lookAfter {
		return
	}
	n := w.meter.Taken()
	if !w.lookedFor.Equal(w.heard) || n < w.looked {
		w.lookedFor, w.looked, w.lookedAt = w.heard, n, now
		return
	}
	if more := n - w.looked; more > strays && float64(more) >= movesLeast*now.Sub(w.lookedAt).Seconds() {
		w.looked, w.lookedAt, w.movedOn = n, now, now
	}
}

// lastWord is when w was last known to carry: when something was said over it,
// what carries it had an answer (wayOptions.news), or its connection was seen to
// carry (look). Under mu.
func (w *way) lastWord() time.Time {
	last := w.heard
	if w.movedOn.After(last) {
		last = w.movedOn
	}
	if w.news != nil {
		if n := w.news(); n.After(last) {
			last = n
		}
	}
	return last
}

// ownRTT is how long w takes to answer with nothing of the session's queued on
// it, as it last did; as it answers, where that is not known. Under mu.
func (w *way) ownRTT() time.Duration {
	if w.freeRTT > 0 {
		return w.freeRTT
	}
	return w.rtt
}

// taken is how many of the session's bytes the far end has said it has.
func (d *durable) taken() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peerHas
}

func init() {
	clientDurable.queued = time.Duration(simF("NOVRA_SIMQC", 0.6) * float64(time.Second))
	serverDurable.queued = time.Duration(simF("NOVRA_SIMQS", 1) * float64(time.Second))
}
