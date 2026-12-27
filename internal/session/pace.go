// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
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

const (
	// roomFirst is what a way has under way before it is known how quick it
	// is; and roomLeast, the least it ever has: some seconds of the slowest
	// line, and as much as leaves a way that is found too slow, once, room to
	// show how quick it is.
	roomFirst = 64 << 10
	roomLeast = 8 << 10
	// paceSpan is how long the quickest a way was found to be stands: for the
	// span it was found in, and the next.
	paceSpan = 2 * time.Second
	// nearSpan is the same for the least time it took: what it takes for the
	// path, and not for what is queued on it. Once a span, for as long as it
	// takes now, a quarter as much is given (nearDip), so that the queue is
	// short and it shows; but, once it did, no less than three quarters of what
	// the path alone holds (nearHolds), as the line would stand idle for long
	// where that is long.
	nearSpan  = 5 * time.Second
	nearDip   = 4
	nearHolds = 0.75
)

// flow is what is under way somewhere, and how quickly it comes through. It is
// told what goes in (give) and what is known to have come out (comes).
type flow struct {
	// under is how many bytes are under way, came how many have come in all,
	// cameAt when that last grew, or something went in where nothing was under
	// way, and wentAt when what came last had gone in.
	under          int
	came           uint64
	cameAt, wentAt time.Time
	// quick is the quickest it was found to be in this span and the one
	// before, in bytes a second; quickAt, when this one began.
	quick   [2]float64
	quickAt time.Time
	// full: it was found so while there was more to go in than went; what was
	// found before says only how quick the flow is at the least.
	full bool
	// near is the least time anything took in this span and the one before,
	// nearAt when this one began, and took how long the last took.
	near   [2]time.Duration
	nearAt time.Time
	took   time.Duration
}

// given says how a flow stood when something went into it.
type given struct {
	at, cameAt, wentAt time.Time
	came               uint64
	// more: there was more to go in than went, so that how quickly it comes
	// through is how quick the flow is.
	more bool
}

// give notes that n bytes go in now, more of them waiting or not.
func (f *flow) give(n int, more bool, now time.Time) given {
	if f.under <= 0 {
		f.under, f.cameAt, f.wentAt = 0, now, now
	}
	f.under += n
	return given{at: now, cameAt: f.cameAt, wentAt: f.wentAt, came: f.came, more: more}
}

// comes notes that n bytes have come out, which went in as g says or before.
func (f *flow) comes(n int, g given, now time.Time) {
	if n <= 0 {
		return
	}
	f.under = max(f.under-n, 0)
	f.came += uint64(n)
	f.cameAt, f.wentAt = now, g.at
	f.took = max(now.Sub(g.at), time.Millisecond)
	if f.near[0] == 0 || f.took < f.near[0] {
		f.near[0] = f.took
	}
	if f.nearAt.IsZero() {
		f.nearAt = now
	} else if now.Sub(f.nearAt) >= nearSpan {
		f.near[1], f.near[0], f.nearAt = f.near[0], f.took, now
	}
	// What came since it went in, in the time that took, or that it took to go
	// in where that is longer: much of it may have come before, unknown, behind
	// something that was lost.
	r := float64(f.came-g.came) / max(now.Sub(g.cameAt), g.at.Sub(g.wentAt), time.Millisecond).Seconds()
	f.full = f.full || g.more
	switch {
	case r >= f.quick[0]:
		f.quick[0] = r
	case !g.more:
		return // it says only how little went in
	}
	if f.quickAt.IsZero() {
		f.quickAt = now
	} else if g.more && now.Sub(f.quickAt) >= paceSpan {
		f.quick[1], f.quick[0], f.quickAt = f.quick[0], r, now
	}
}

// drop forgets what is under way: it is not to come any more.
func (f *flow) drop() { f.under = 0 }

// rate is how quick the flow is, in bytes a second, or, where that is not known,
// how quick at the least, perhaps 0.
func (f *flow) rate() (r float64, known bool) { return max(f.quick[0], f.quick[1]), f.full }

// takes is how long what goes in takes to come out now; 0 where nothing went in
// lately.
func (f *flow) takes(now time.Time) time.Duration {
	if f.under <= 0 && now.Sub(f.cameAt) > f.took {
		return 0
	}
	return f.took
}

// least is the least time anything took of late.
func (f *flow) least() time.Duration {
	if f.near[1] > 0 && f.near[1] < f.near[0] {
		return f.near[1]
	}
	return f.near[0]
}

// dips reports whether the flow is to be short now, so that the time of its path
// shows.
func (f *flow) dips(now time.Time) bool {
	if f.nearAt.IsZero() || f.took == 0 {
		return false
	}
	in := now.Sub(f.nearAt)
	return in >= nearSpan/2 && in < nearSpan/2+min(f.took, nearSpan/2)
}

// dipEnds is in how long the flow is to be short no more (dips); 0 where it is
// not.
func (f *flow) dipEnds(now time.Time) time.Duration {
	if !f.dips(now) {
		return 0
	}
	return nearSpan/2 + min(f.took, nearSpan/2) - now.Sub(f.nearAt)
}

// room is how many bytes may be under way for the flow to have about as many as
// come through in d, or in half that and what its path alone takes, where that
// is longer; most at the most.
func (f *flow) room(d time.Duration, most int, now time.Time) int {
	r, known := f.rate()
	n := r * max(d, d/2+f.least()).Seconds()
	if n >= float64(most) {
		return most
	}
	if !known {
		return min(max(int(n), roomFirst), most)
	}
	if f.dips(now) {
		if n /= nearDip; f.near[1] > 0 {
			n = max(n, nearHolds*r*f.least().Seconds())
		}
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
func (w *way) has(has uint64, now time.Time) {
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
	w.flow.comes(came, last, now)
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
func (w *way) passed(put uint64, now time.Time) {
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
	w.flow.comes(came, last, now)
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
