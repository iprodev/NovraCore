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
	// was is how that stood half a paceSpan to a whole one ago.
	was [2]stood
	// quick is how quick it is, in bytes a second, over about the last round trip, or the
	// last paceSpan where that is shorter.
	quick float64
	// full: it was found so while there was more to go in than went; what was
	// found before says only how quick the flow is at the least.
	full bool
	// took is how long what came last took until that was known here, knownAt; of that,
	// queued is what it waited for this flow's own, as far as is known: what it
	// took to come by the far end's clock, less the least it took so (least, at leastAt).
	took, queued time.Duration
	knownAt      time.Time
	least        time.Duration
	leastAt      time.Time
	// path is what the way there and back takes with nothing waiting at either end: what the
	// first of it took, and by how much least changed since.
	path time.Duration
	// low: little goes in, so that the queue is gone and least shows.
	low  bool
	lows int
	// lately is the least of what took to come there since latelyAt, a round trip or two.
	lately   time.Duration
	latelyAt time.Time
	// most is the quickest it was in this span of ten seconds and the one before.
	most   [2]float64
	mostAt time.Time
}

// stood is how much of a flow had come at a time, by the far end's clock, and when what had
// come last had gone in.
type stood struct {
	came           uint64
	cameAt, wentAt time.Time
}

// given says how a flow stood when something went into it.
type given struct {
	at time.Time
	stood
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
		f.under, f.cameAt, f.wentAt, f.was = 0, time.Time{}, now, [2]stood{}
	}
	f.under += n
	return given{at: now, stood: stood{f.came, f.cameAt, f.wentAt}, more: more, low: f.low}
}

// comes notes that n bytes have come out by at, by the clock of whoever says so, which went
// in as g says or before; it is known now.
func (f *flow) comes(n int, g given, at, now time.Time) {
	if f.sim == nil {
		f.sim = simC
	}
	f.nears(at.Sub(g.at), g, now)
	if n <= 0 {
		return
	}
	f.under = max(f.under-n, 0)
	f.came += uint64(n)
	// What came since it went in, or in the last paceSpan, in the time that took, or that it
	// took to go in where that is longer: much of it may have come before, unknown, behind
	// something that was lost.
	since := g.stood
	if w := f.was[1]; !w.cameAt.IsZero() && w.came > since.came {
		since = w
	}
	in := f.took
	if !since.cameAt.IsZero() {
		in = at.Sub(since.cameAt)
	}
	came := float64(f.came - since.came)
	r := came / max(in, g.at.Sub(since.wentAt), time.Millisecond).Seconds()
	f.wentAt = g.at
	if at.After(f.cameAt) {
		f.cameAt = at
	}
	if f.was[0].cameAt.IsZero() || f.cameAt.Sub(f.was[0].cameAt) >= f.sim.span2/2 {
		f.was = [2]stood{{f.came, f.cameAt, f.wentAt}, f.was[0]}
	}
	switch {
	case !g.more, g.low:
		f.quick = max(f.quick, r) // it says only how little went in
	case !f.full:
		f.full, f.quick = true, max(f.quick, r)
	default:
		f.quick += (min(r, 4*f.quick) - f.quick) * min(float64(n)/came*f.sim.gain, 1)
	}
}

// nears notes that what went in as g says took there to come, by the far end's clock.
func (f *flow) nears(there time.Duration, g given, now time.Time) {
	f.took, f.knownAt = max(now.Sub(g.at), time.Millisecond), now
	least := f.least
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
	stale := now.Sub(f.leastAt).Seconds() >= f.sim.span ||
		f.quick < max(f.most[0], f.most[1])*f.sim.falls && f.queued.Seconds() >= 0.4 && now.Sub(f.leastAt) >= 2*f.took
	if now.Sub(f.latelyAt).Seconds() >= max(f.sim.lately*min(f.took.Seconds(), 1.5), 1) {
		stale = stale || (f.lately-f.least).Seconds() > f.sim.grown*f.aim(time.Second, f.took-f.queued).Seconds()
		f.lately, f.latelyAt = there, now
	}
	if stale {
		f.low = true
		f.most = [2]float64{}
		f.lows++
	}
}

// aim is how long what goes in is to wait for what went in before it.
func (f *flow) aim(d, rest time.Duration) time.Duration {
	far := time.Duration(f.sim.far * float64(max(rest-f.path, 0)))
	return max(d-rest-far, time.Duration(f.sim.aim*float64(d)))
}

const (
	mostSpan  = 10 * time.Second
	leastNear = 50 * time.Millisecond
)

func simF(name string, or float64) float64 {
	if n, err := strconv.ParseFloat(os.Getenv(name), 64); err == nil {
		return n
	}
	return or
}

// simSet are what a try goes by, of each end.
type simSet struct {
	aim, late, gain, span, lately, grown, low, latePath, falls, far float64
	span2                                                      time.Duration
}

func simOf(side string) *simSet {
	aim, late, far := 0.5, 0.5, 0.
	if side == "C" {
		aim, late, far = 0.17, 0.17, 1.
	}
	f := func(name string, or float64) float64 {
		return simF("NOVRA_SIM"+side+"_"+name, simF("NOVRA_SIM"+name, or))
	}
	return &simSet{aim: f("AIM", aim), late: f("LATE", late), gain: f("GAIN", 1), span: f("SPAN", 60), span2: time.Duration(f("PACE", 1.5) * 1e9), lately: f("LATELY", 2), grown: f("GROWN", 2), low: f("LOW", 0.75), latePath: f("LATEPATH", 1), falls: f("FALLS", 0.5), far: f("FAR", far)}
}

var simC, simS = simOf("C"), simOf("S")

// more is in how long there is room for n more bytes though nothing is heard until then; 0
// where that is not to be waited for.
func (f *flow) more(n, room int) time.Duration {
	r, known := f.rate()
	if !known || r <= 0 || f.low || f.under < room {
		return 0
	}
	return time.Duration(float64(f.under-room+n) / r * 1e9)
}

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
	case !f.knownAt.IsZero():
		t += min(now.Sub(f.knownAt), max(time.Duration(f.sim.late*float64(d)), time.Duration(f.sim.latePath*float64(f.path))))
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

// sent is some of the session's bytes that went on a way, at a time: from the place put on
// it. again: they had gone on another before, so that the far end may have them from there.
type sent struct {
	span
	at    time.Time
	put   uint64
	again bool
}

// laid is what went on a way, up to the place put on it, and is not known to have come on it.
type laid struct {
	given
	n   int
	put uint64
}

// goes notes that s goes on w now, more waiting or not. Under mu.
func (w *way) goes(s span, again, more bool, now time.Time) {
	n := int(s.to - s.from)
	if w.inflightLen == 0 {
		w.progress = now
	}
	w.put += uint64(n)
	w.inflight = append(w.inflight, sent{span: s, at: now, put: w.put, again: again})
	w.inflightLen += n
	w.laid = append(w.laid, laid{given: w.flow.give(n, more, now), n: n, put: w.put})
	w.used(now)
}

// has takes from what is under way on w what the far end has, all below has.
// What was put on w before any of it has come too, in whatever place, but for what had gone
// on another: that may have come there. Under mu.
func (w *way) has(has uint64, at, now time.Time) {
	put, any, kept := uint64(0), false, w.inflight[:0]
	for _, s := range w.inflight {
		if s.from < has {
			any = true
			if s.to <= has && !s.again {
				put = s.put // they are in the order they were put on it
			}
			to := min(s.to, has)
			w.inflightLen -= int(to - s.from)
			s.from = to
		}
		if s.to > has {
			kept = append(kept, s)
		}
	}
	if w.inflight = kept; len(kept) == 0 {
		w.inflight = nil
	}
	if !any {
		return
	}
	w.progress, w.arrived = now, now
	n, last := w.through(put)
	if n > 0 {
		w.flow.comes(n, last, at, now)
	}
}

// through takes from what was laid on w what was up to the place put: it has come. It
// returns how much that is, and how the last of it had gone. Under mu.
func (w *way) through(put uint64) (n int, last given) {
	i := 0
	for ; i < len(w.laid) && w.laid[i].put <= put; i++ {
		n, last = n+w.laid[i].n, w.laid[i].given
	}
	if w.laid = w.laid[i:]; len(w.laid) == 0 {
		w.laid = nil
	}
	return n, last
}

// passed notes that a ping that went as g says, after all that was put on w up to put, has
// come, and that with it. Under mu.
func (w *way) passed(put uint64, g given, at, now time.Time) {
	n, _ := w.through(put)
	w.flow.comes(n, g, at, now)
}

// tells reports whether something under way on w will tell that there is room again once it
// has come: something that had gone on no other, before the place gap in the session, up to
// which nothing is missing. Under mu.
func (w *way) tells(gap uint64) bool {
	if len(w.laid) == 0 {
		return true
	}
	for _, s := range w.inflight {
		if !s.again && s.put >= w.laid[0].put && s.from <= gap {
			return true
		}
	}
	return false
}

// spans are what is under way on w, by its place in the session, and it is no
// more: it goes on another, or again. Under mu.
func (w *way) spans() []span {
	out := make([]span, 0, len(w.inflight))
	for _, s := range w.inflight {
		out = append(out, s.span)
	}
	w.inflight, w.inflightLen = nil, 0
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
	clientDurable.queued = time.Duration(simF("NOVRA_SIMQC", 0.9) * float64(time.Second))
	serverDurable.queued = time.Duration(simF("NOVRA_SIMQS", 1) * float64(time.Second))
}
