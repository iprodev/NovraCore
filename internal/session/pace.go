// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"cmp"
	"time"
)

// How much waits below the session.
//
// What a way was given and its far end has not yet had waits in the system's
// buffers, in a CDN's requests, and in the network's own queues, in the order it
// was given: nothing overtakes it there, no ping, no request of an application's
// and no answer to one. On a line that carries 40 KB a second, the 4 MiB a way
// may have under way are 100 seconds of it, a way that carried them well was
// taken for one that the network had stopped, and beside a download no name was
// found. So either end gives a way about as much as it carries in a second
// (durableConfig.queued), as it is found to: by how much the far end has had of
// what it was given, and in what time. On a line so quick that this is more than
// a way may have under way at all, nothing changes.
//
// What the far end says of it waits there in turn, behind what that end sends;
// where both send much, neither could tell its own queue from the other's by how
// long its word took. So it says when what it tells of came, by its own clock
// (noise.Times): how far that is from this one's is not known, but by how much
// longer something took to come there than the least that anything did is, and that
// is what it waited for what this end had sent before.

const (
	// roomFirst is what a way has under way before it is known how quick it
	// is: about what TCP sends before it hears of any; and roomLeast, the least
	// it ever has, but for the moments of flow.low: some seconds of the slowest
	// line, and as much as leaves a way that is found too slow, once, room to show
	// how quick it is.
	// Of a way whose making took more than a second, it is as much for each: on a long path
	// it is a while until any of it is heard of.
	roomFirst = 16 << 10
	roomLeast = 8 << 10
	// paceSpan is over how long it is found how quick a way is, beside over the last round
	// trip, where that takes longer: a way that got slower is known by it sooner.
	paceSpan = 1500 * time.Millisecond
	// leastFor is for how long the least time anything took to come there stands
	// though nothing comes in that any more, but for leastNear: the path may have
	// got longer. Then, or once all that went in over about two round trips waited
	// tooLong of what it was to (flow.aim), less is under way for a moment (flow.low),
	// lowPart of what the path holds, so that nothing waits, and it is found anew.
	// A connection made while another of its way in goes on, or did knownFor ago, begins with
	// what is known of that; and what a connection begins with is looked at leastSoon after.
	leastFor  = time.Minute
	leastNear = 50 * time.Millisecond
	leastSoon = 5 * time.Second
	knownFor  = 2 * time.Second
	tooLong   = 1.5
	lowPart   = 0.75
	// pathPart is how long what goes in is to wait for what went before it at
	// least, of what the path takes: where that is long, so is the time until
	// what was lost comes again, and what came meanwhile is not known of before.
	pathPart = 0.75
	// What the server sends on a way that carries more than quickFrom a second (flow.loose)
	// may have more under way, to twice as much at twice this: on such a line it does not
	// wait for long, and where that is far and loses much, more is held up behind what was
	// lost. burstsFrom is that of a way over QUIC, which holds back by itself what the path
	// has no room for, so that little of it waits there; and where the network stops one of
	// its ports after the other, all that comes in a second does in some moments of it, for
	// each of which there is to be enough.
	quickFrom  = 400 << 10
	burstsFrom = 100 << 10
	// growsBy is how much quicker a way is found again and again while it is not known yet
	// how quick it is (flow.grew).
	growsBy = 1.25
)

// flow is what is under way somewhere, and how quickly it comes through. It is
// told what goes in (give) and what is known to have come out (comes).
type flow struct {
	// under is how many bytes are under way.
	under int
	stood
	// was is how it stood half a paceSpan to a whole one ago, and since then.
	was [2]stood
	// quick is how quick it is, in bytes a second, over about the last round
	// trip, or paceSpan where that says less. full: it was found so while there was
	// more to go in than went; what was found before says only how quick the flow is
	// at the least.
	quick float64
	full  bool
	// grew is how quick it was found, at grewAt, when that last was a quarter more than
	// before: how quick it is is still being found then, and what says that it is quicker is
	// believed at once, until what went in a round trip later, when there was more under way
	// for it, has come and found it no quicker by a quarter. A zero grewAt: it is found.
	grew   float64
	grewAt time.Time
	// took is how long what came last took until that was known here, knownAt; of
	// that, queued is what it waited for this flow's own, as far as is known: what
	// it took to come there less the least anything did, last at leastAt. That is looked
	// at anew at lookAt.
	took, queued, least time.Duration
	// rest is what is left of took, over the last few acks: what it takes there and back
	// besides waiting for this flow's own.
	rest                     time.Duration
	knownAt, leastAt, lookAt time.Time
	// lately is the least that anything took to come there since latelyAt, in this
	// round trip or two, and in those before.
	lately   [2]time.Duration
	latelyAt time.Time
	// path is what the way there and back takes with nothing waiting at either
	// end: what the first of it took, and by how much least changed since.
	path time.Duration
	// low: little goes in, so that least shows (leastFor).
	low bool
	// first is what may be under way before it is known how quick it is; 0, roomFirst.
	first int
	// loose is how quick it has to be for more to be under way (quickFrom); 0, however
	// quick it is there is not.
	loose float64
}

// stood is how much of a flow had come at a time, by the far end's clock, and when
// what had come last had gone in.
type stood struct {
	came           uint64
	cameAt, wentAt time.Time
}

// known is what is known of a way in (way.name) with nothing waiting on it: the least time
// anything took to come there, last at at, and what the path takes there and back.
type known struct {
	least, path time.Duration
	at          time.Time
	// heard is when something last came on a connection of it.
	heard time.Time
}

// given says how a flow stood when something went into it.
type given struct {
	at time.Time
	stood
	// more: there was more to go in than went, so that how quickly it comes
	// through is how quick the flow is. low: the flow was low.
	more, low bool
}

// give notes that n bytes go in now, more of them waiting or not.
func (f *flow) give(n int, more bool, now time.Time) given {
	if f.under <= 0 {
		f.under, f.cameAt, f.wentAt, f.was = 0, time.Time{}, now, [2]stood{}
	}
	f.under += n
	return given{at: now, stood: f.stood, more: more, low: f.low}
}

// comes notes that n bytes have come out, and what went in as g says after them, by at,
// by the clock of whoever says so; it is known now.
func (f *flow) comes(n int, g given, at, now time.Time) {
	f.nears(at.Sub(g.at), g, now)
	if n <= 0 {
		return
	}
	f.under = max(f.under-n, 0)
	f.came += uint64(n)
	// What came since it went in, in the time that took, or that it took to go in where that
	// is longer: much of it may have come before, unknown, behind something that was lost. Or
	// what came in the last paceSpan, but only where that is less: what was held up comes all
	// at once in the end.
	came, r := f.since(g.stood, g, at)
	if w := f.was[0]; !w.cameAt.IsZero() && w.came > g.came {
		if c, l := f.since(w, g, at); l < r {
			came, r = c, l
		}
	}
	if f.wentAt = g.at; at.After(f.cameAt) {
		f.cameAt = at
	}
	if l := f.was[1].cameAt; l.IsZero() || f.cameAt.Sub(l) >= paceSpan/2 {
		f.was = [2]stood{f.was[1], f.stood}
	}
	switch {
	case !g.more, g.low:
		f.quick = max(f.quick, r) // it says only how little went in
	case !f.full:
		f.full, f.quick = true, max(f.quick, r)
		f.grew, f.grewAt = f.quick, now
	case r > f.quick && !f.grewAt.IsZero():
		if f.quick = r; r >= f.grew*growsBy {
			f.grew, f.grewAt = r, now
		}
	default:
		f.quick += (min(r, 4*f.quick) - f.quick) * float64(n) / came
	}
	if !f.grewAt.IsZero() && g.at.Sub(f.grewAt) > f.took {
		f.grewAt = time.Time{}
	}
}

// since is how much came since the flow stood so, until what went in as g says did at at, and
// how quick that is, in bytes a second.
func (f *flow) since(so stood, g given, at time.Time) (came, r float64) {
	in := f.took
	if !so.cameAt.IsZero() {
		in = at.Sub(so.cameAt)
	}
	came = float64(f.came - so.came)
	return came, came / max(in, g.at.Sub(so.wentAt), time.Millisecond).Seconds()
}

// nears notes that what went in as g says took there to come, by the far end's clock and
// this one's, however far apart they are.
func (f *flow) nears(there time.Duration, g given, now time.Time) {
	f.took, f.knownAt = max(now.Sub(g.at), time.Millisecond), now
	least := f.least
	if f.leastAt.IsZero() {
		f.path, least = f.took, there
	}
	switch {
	case f.leastAt.IsZero():
		f.least, f.leastAt, f.lookAt = there, now, now.Add(leastSoon)
		f.lately, f.latelyAt = [2]time.Duration{there, there}, now
	case there < f.least+leastNear:
		f.least, f.leastAt, f.lookAt, f.low = min(f.least, there), now, now.Add(leastFor), false
	case f.low && g.low && !g.at.Before(f.leastAt):
		// What is lost, and lost again as it goes again, holds up all that went after it for some
		// seconds: that is no longer path. So it is taken for twice as long as it was at the most,
		// and what goes in from now on tells whether it is, or longer yet.
		most := f.least + max(f.path, leastNear)
		f.least, f.leastAt, f.lookAt, f.low = min(there, most), now, now.Add(leastFor), there > most
		f.lately, f.latelyAt = [2]time.Duration{f.least, f.least}, now
	}
	f.queued = min(max(there-f.least, 0), f.took)
	if rest := f.took - f.queued; f.rest == 0 || rest < f.rest {
		f.rest = rest
	} else {
		f.rest += (rest - f.rest) / 4 // one ack that was held up says little
	}
	f.path = min(max(f.path+f.least-least, 0), f.took)
	if now.Sub(f.latelyAt) >= max(2*min(f.took, paceSpan), time.Second) {
		f.lately, f.latelyAt = [2]time.Duration{f.lately[1], there}, now
	}
	f.lately[1] = min(f.lately[1], there)
}

// is has the flow, which begins, go by what is known of its way in: what it takes itself at
// first may be what waits there of the connection before it, which goes on for a while. It is
// looked at again before long, for the path may be another by now.
func (f *flow) is(k known, now time.Time) {
	f.least, f.leastAt, f.lookAt, f.path = k.least, k.at, now.Add(leastSoon), k.path
	f.lately, f.latelyAt = [2]time.Duration{k.least, k.least}, now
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

// aim is how long what goes in is to wait for what went in before it: what is left of
// c.queued beside what it takes else until it is known to have come; where c.yields, less by
// as much as what the far end sends has its word of that wait there.
func (f *flow) aim(c *durableConfig) time.Duration {
	rest, queued := f.rest, c.queued
	if f.loose > 0 {
		queued = time.Duration(float64(queued) * min(max(f.quick/f.loose, 1), 2))
	}
	left := queued - rest
	if c.yields {
		left -= max(rest-f.path, 0)
	}
	return max(left, c.waits, time.Duration(pathPart*float64(f.path)))
}

// room is how many bytes may be under way: as many as come through while what goes in waits
// so long (aim) and is heard of; and in the time that nothing was heard, for a while.
func (f *flow) room(c *durableConfig, now time.Time) int {
	r, known := f.rate()
	rest, aim := f.rest, f.aim(c)
	t := rest + aim
	if !f.knownAt.IsZero() {
		t += min(now.Sub(f.knownAt), max(c.waits, f.path))
	}
	n := r * t.Seconds()
	switch {
	case n >= float64(c.wayWindow):
		f.low = false
		return c.wayWindow
	case !known:
		return min(max(int(n), cmp.Or(f.first, roomFirst)), c.wayWindow)
	case !f.low && float64(f.under) >= n:
		f.low = !now.Before(f.lookAt) || f.lately[0]-f.least > time.Duration(tooLong*float64(aim))
	}
	least := roomLeast
	if f.low {
		n, least = r*max(lowPart*rest.Seconds(), c.queued.Seconds()/8), dnsTurn
	}
	return min(max(int(n), least), c.wayWindow)
}

// more is in how long there is room for n more bytes, though nothing is heard until then; 0
// where that is not to be waited for.
func (f *flow) more(n, room int) time.Duration {
	r, known := f.rate()
	if !known || r <= 0 || f.low || f.under < room {
		return 0
	}
	return time.Duration(float64(f.under-room+n) / r * 1e9)
}

// roomOn is how many bytes w may have under way. Under mu.
func (d *durable) roomOn(w *way, now time.Time) int {
	if w.short {
		return shortWindow
	}
	if d.cfg.queued <= 0 || w.last {
		return d.cfg.wayWindow
	}
	return w.flow.room(&d.cfg, now)
}

// notes keeps what w, which is over or has another beside it now, knows of its way in: the
// shortest path of those there were, but for one that was long ago. Under mu.
func (d *durable) notes(w *way) {
	f := &w.flow
	if w.name == "" || w.short || w.last || f.leastAt.IsZero() {
		return
	}
	k, ok := d.known[w.name]
	if ok && k.path < f.path && k.at.After(f.leastAt.Add(-leastFor)) {
		k.heard = later(k.heard, w.heard)
	} else {
		k = known{f.least, f.path, f.leastAt, later(k.heard, w.heard)}
	}
	if d.known == nil {
		d.known = map[string]known{}
	}
	d.known[w.name] = k
}

// asBefore has w, which was made now, begin with what is known of its way in where a
// connection of that came on until now. What is known of one that is silent may be another
// network's, and nothing of that one waits on the line. Under mu.
func (d *durable) asBefore(w *way, now time.Time) {
	for _, o := range d.ways {
		if o.name == w.name {
			d.notes(o)
		}
	}
	if k, ok := d.known[w.name]; ok && now.Sub(k.heard) < knownFor && !w.short && !w.last {
		w.flow.is(k, now)
	}
}

// step is how many bytes go on a way at a time that may have room under way: a
// part of that, so that there is not much more.
func step(room int) int {
	return min(max(room/8, dnsTurn), dataChunk)
}

// sent is some of the session's bytes that went on a way, at a time: from the place put on
// it. again: they had gone on another before, so that the far end may have them from there,
// and how quick this one is does not show; no matter over DNS, nor over short connections.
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

// goes notes that s goes on w now, again or not, more waiting or not. Under mu.
func (w *way) goes(s span, again, more bool, now time.Time) {
	n := int(s.to - s.from)
	if w.inflightLen == 0 {
		w.progress = now
	}
	w.put += uint64(n)
	w.inflight = append(w.inflight, sent{span: s, at: now, put: w.put, again: again && !w.short && !w.last})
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
			w.acked += uint64(to - s.from)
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
	w.come = max(w.come, put)
	return n, last
}

// taken is how much of what was put on w the far end is known to have: of what had gone on
// another way before too, which says nothing of how quick this one is (has), but where that
// came on none, that this one carries. Under mu.
func (w *way) taken() uint64 {
	n := w.acked
	for _, s := range w.inflight {
		if s.put > w.come {
			break // they are in the order they were put on it
		}
		n += uint64(s.to - s.from)
	}
	return n
}

// passed notes that a ping that went as g says, after all that was put on w up to put, has
// come, and that with it. Under mu.
func (w *way) passed(put uint64, g given, at, now time.Time) {
	n, _ := w.through(put)
	w.flow.comes(n, g, at, now)
}

// tells reports whether something under way on w tells, once it has come, that there is
// room again: something that had gone on no other, before which nothing is to go again.
// Under mu.
func (d *durable) tells(w *way) bool {
	if len(w.laid) == 0 {
		return true
	}
	for _, s := range w.inflight {
		if !s.again && s.put >= w.laid[0].put && (len(d.resend) == 0 || s.from <= d.resend[0].from) {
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
	w.acked = w.taken()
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
// it, as it last did; as it answers, or did as it was made, where that is not known.
// Under mu.
func (w *way) ownRTT() time.Duration { return cmp.Or(w.freeRTT, w.trip()) }

// taken is how many of the session's bytes the far end has said it has.
func (d *durable) taken() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peerHas
}
