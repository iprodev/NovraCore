// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"slices"
	"time"
)

// A port that is left before the network stops it is left for one that nothing is known of. On some
// networks many a flow over UDP is dead from its beginning: nothing that goes on it is answered, and
// another that is begun beside it is fine. And where much goes either way the far end takes its time
// to go on to the next, which is taken for silent meanwhile. So a Hopper that holds
// (HopperConfig.Holds) has the port in use until the next has answered: some time before it is to be
// left the next is tried beside it, and the first tryCopies packets go to both. Where nothing came on
// that after tryWaits another is tried, and after triesMost in a row none for triesRest, or until the
// one in use is silent. The first that answers is the one in use from then on. After one that is
// silent two are tried at once: each packet goes to both, until one answers. And where nothing came
// from the far end at all for tryWaits one more is tried, once.
//
// It is to be left soon by what it is left after: so long, or so many packets, as many as there will be by
// the time that the next has answered. But where a port lets few packets through, as far as is known, and
// no flow was found dead, it is left for the next at once, as by a Hopper that does not hold: more than
// one lets through may be under way by that time.
const (
	// tryWaits is how long a port that is tried is waited for, or two times as long as the soonest
	// answer took, if that is longer. So long before the one in use is to be left the first is tried.
	tryWaits  = 600 * time.Millisecond
	tryCopies = 3
	triesMost = 4
	triesRest = time.Minute
	// Packets of up to trySmall bytes all go to both where the two are from one socket: the far end
	// answers from that of its ports where something came last, and is to go on from the next at once.
	trySmall = 300
)

// holding is what a Hopper that holds goes by, all of it under the Hopper's mu. Either something
// came on the port in use, and there may be others that are tried beside it; or nothing did yet, and
// what goes on it goes to the last of those too.
type holding struct {
	// tries are those that are tried, the one tried last, the last. None was answered: the first that
	// is takes the place of the one in use.
	tries []*flow
	// before is the port that was left at since as nothing came on it any more. It is gone back to
	// where something does after all, and nothing on those that are tried in its place.
	before *flow
	since  time.Time
	// inRow is how many were tried one after another, beside one that answered, that did not; none
	// is before rests.
	inRow int
	rests time.Time
	// soonest is how soon a port was answered first, at the soonest.
	soonest time.Duration
	// second has the packets go first to the other of two that are both tried.
	second bool
	// more: nothing had come at all, and one more was tried for that.
	more bool
}

// waits is how long a port that is tried is waited for.
func (o *holding) waits() time.Duration { return max(tryWaits, 2*o.soonest) }

// answers reports whether something came on f that may be for what went at at, or after.
func (o *holding) answers(f *flow, at int64) bool {
	return !f.unheard() && f.heard.Load() >= at+int64(o.soonest)
}

// goesLocked returns to which port the next packet goes, of so many bytes, and too, to which besides,
// if any. Under h.mu.
func (h *Hopper) goesLocked(bytes int, now time.Time) (f, too *flow) {
	o := h.hold
	f = h.on.Load()
	if b := o.before; b != nil {
		switch gone := now.Sub(o.since); {
		case gone >= oldKept:
			o.before = nil // nothing comes on it any more
		case gone >= o.waits() && o.answers(b, o.since.UnixNano()):
			f = h.backLocked(now)
		}
	}
	switch {
	case o.soonest == 0 && !o.more && f.began.Load() != 0 && now.UnixNano()-f.began.Load() >= int64(tryWaits):
		o.more = true
		h.tryLocked(now)
	case !f.unheard() && h.leavesAtOnce() && h.spent(f, now, false):
		return h.leaveLocked(f, now), nil
	case len(o.tries) > 0:
		h.nextTryLocked(f, now)
	case !now.Before(o.rests) && h.due(f, now, tryWaits):
		h.tryLocked(now)
	}
	if n := len(o.tries); n > 0 {
		if last := o.tries[n-1]; f.unheard() || last.copies > 0 || bytes <= trySmall && last.sock == f.sock {
			last.copies--
			too = last
		}
	}
	return f, too
}

// writeBoth sends p to f, the port in use, and to too. Under h.mu, which it gives up.
func (h *Hopper) writeBoth(f, too *flow, p []byte, now time.Time) (n int, err error) {
	// The far end takes the first of two packets that are the same for one that comes from where that
	// does, and leaves the other out. So the one that is tried has it first; and of two that are both
	// tried, each in turn: one of them may get there, and no answer come back.
	a, b := too, f
	if f.unheard() {
		if h.hold.second {
			a, b = f, too
		}
		h.hold.second = !h.hold.second
	}
	ahead, behind := h.firstLocked(a, now), h.firstLocked(b, now)
	// Where the two are from one socket they are one to the far end, which answers from that of its
	// ports where something came last; unless a NAT makes two of them.
	again := a.sock == b.sock
	a.up.Add(int64(len(ahead)) + 1)
	b.up.Add(int64(len(behind)) + 1)
	if again {
		a.up.Add(1)
	}
	h.mu.Unlock()
	for _, first := range ahead {
		h.send(a, first)
	}
	n, err = h.send(a, p)
	for _, first := range behind {
		h.send(b, first)
	}
	if m, failed := h.send(b, p); err != nil {
		n, err = m, failed
	}
	if again {
		h.send(a, p)
	}
	return n, err
}

// leavesAtOnce reports whether a port that had as many packets as one is left after is left for the next
// at once, whatever becomes of that.
func (h *Hopper) leavesAtOnce() bool { return h.limits.After() < afterMost && !h.limits.deads() }

// leaveLocked goes on from f to the next port at once. Under h.mu.
func (h *Hopper) leaveLocked(f *flow, now time.Time) *flow {
	o := h.hold
	var next *flow
	if n := len(o.tries); n > 0 {
		next = o.tries[n-1]
	} else if next = h.nextLocked(f, false); next == nil {
		return f // no other socket can be opened
	}
	o.before, o.tries, o.inRow = nil, nil, 0
	h.on.Store(next)
	h.meter.Moved()
	h.limits.left(now, h.fastLocked(now))
	h.tidyLocked()
	return next
}

// tryLocked tries the next port beside the one in use. Under h.mu.
func (h *Hopper) tryLocked(now time.Time) {
	o := h.hold
	last := h.on.Load()
	if n := len(o.tries); n > 0 {
		last = o.tries[n-1]
	}
	next := h.nextLocked(last, false)
	if next == nil {
		o.rests = now.Add(time.Second)
		return
	}
	next.copies = tryCopies
	o.tries = append(o.tries, next)
}

// nextTryLocked tries another port beside f, which is in use, where the last one that was tried had
// its time, and something came on f meanwhile: where nothing did it says nothing of the other. Under
// h.mu.
func (h *Hopper) nextTryLocked(f *flow, now time.Time) {
	o := h.hold
	began := o.tries[len(o.tries)-1].began.Load()
	if began == 0 || now.UnixNano()-began < int64(o.waits()) || !o.answers(f, max(began, f.back.Load())) {
		return
	}
	h.limits.fared(o.tries[len(o.tries)-1], false)
	if o.inRow++; o.inRow < triesMost {
		h.tryLocked(now)
		return
	}
	o.inRow, o.rests, o.tries = 0, now.Add(triesRest), nil
	h.tidyLocked()
}

// backLocked goes back to the port before the one in use, and tries another beside it; what was not
// answered may be yet. Under h.mu.
func (h *Hopper) backLocked(now time.Time) *flow {
	o, b := h.hold, h.hold.before
	o.before, o.tries = nil, append(o.tries, h.on.Load())
	b.back.Store(now.UnixNano())
	b.said = h.said
	h.on.Store(b)
	h.tryLocked(now)
	return b
}

// heardLocked takes that something came on f for the first time. Under h.mu.
func (h *Hopper) heardLocked(f *flow, now time.Time) {
	o, on := h.hold, h.on.Load()
	if took := time.Duration(now.UnixNano() - f.began.Load()); o.soonest == 0 || took < o.soonest {
		o.soonest = took
	}
	h.limits.fared(f, true)
	switch {
	case f == on:
	case !slices.Contains(o.tries, f):
		return
	case on.answers:
		// It is left before it is stopped.
		h.on.Store(f)
		h.meter.Moved()
		h.limits.left(now, h.fastLocked(now))
	default:
		h.on.Store(f) // one of two that were tried at once
	}
	for _, other := range append(o.tries, on) {
		if began := other.began.Load(); other.unheard() && began != 0 && now.UnixNano()-began >= int64(o.waits()) {
			h.limits.fared(other, false)
		}
	}
	f.answers, f.said = true, h.said
	o.before, o.tries, o.inRow = nil, nil, 0
	h.tidyLocked()
}

// stoppedLocked goes on from f, on which nothing comes any more, over two at once. Under h.mu.
func (h *Hopper) stoppedLocked(f *flow, now time.Time) {
	o := h.hold
	o.inRow, o.rests = 0, time.Time{}
	next, two := h.nextLocked(f, true), h.nextLocked(f, true)
	if next == nil {
		return // no other socket can be opened
	}
	if f.unheard() {
		o.tries = append(o.tries, f)
	} else {
		o.before, o.since = f, now
	}
	if two != nil {
		o.tries = append(o.tries, two)
	}
	h.on.Store(next)
	h.meter.Moved()
	h.tidyLocked()
}

// nextLocked is the next port of the round, or, after the last, the first of another over another
// socket: in the place of was, which is stopped, or is left before it is. It is nil where no other
// socket can be opened. Under h.mu.
func (h *Hopper) nextLocked(was *flow, stopped bool) *flow {
	s := h.socks[len(h.socks)-1]
	if len(h.order) == 0 || s.leaves {
		fresh, err := h.socket()
		if err != nil {
			return nil
		}
		h.shuffle()
		h.addLocked(fresh)
		s = fresh
	}
	f := h.flowTo(s, h.take())
	f.planned, f.after = !stopped, was.leftFor(stopped)
	return f
}

// tidyLocked has the sockets over which nothing goes any more be read for as long as what is under
// way may come (oldKept), and then closed. Under h.mu.
func (h *Hopper) tidyLocked() {
	for _, s := range h.socks {
		if s.leaves || h.usesLocked(s) {
			continue
		}
		s.leaves = true
		time.AfterFunc(oldKept, func() {
			h.mu.Lock()
			if s.leaves = false; h.closed || h.usesLocked(s) {
				h.mu.Unlock()
				return
			}
			h.socks = slices.DeleteFunc(h.socks, func(o *socket) bool { return o == s })
			h.mu.Unlock()
			s.conn.Close()
		})
	}
}

// usesLocked reports whether something goes over s, or may again. Under h.mu.
func (h *Hopper) usesLocked(s *socket) bool {
	o := h.hold
	return h.on.Load().sock == s || o.before != nil && o.before.sock == s || slices.ContainsFunc(o.tries, func(t *flow) bool { return t.sock == s })
}
