// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"log/slog"
	"slices"
	"sync"
	"time"
)

// On some networks many a flow over UDP is dead from its beginning: nothing that goes on it is
// answered, and another that is begun beside it is fine. There a port that is left before the
// network stops it is left for one that may be dead, and so may be the next that is gone on to
// then, each found out only once it was silent for a while. So a Hopper that holds
// (HopperConfig.Holds) has the port in use until the next has answered:
//
//   - Where flows were seen to be dead (Deads), the next is tried beside it, some time before it is
//     to be left: the first tryCopies packets go to both. Where nothing came after tryWaits another
//     is tried, and after triesMost in a row none for triesRest, or until the one in use is silent.
//     The first that answers is the one in use from then on.
//   - Where none was seen, the next is gone on to at once, as ever: where a network lets so many
//     packets through a port and no more, the one that is held until then is used up in the
//     meantime, and what goes over it is lost. But the one before is not given up: it is gone back to
//     where nothing came on the next after tryWaits, and another is tried beside it.
//   - After a port that is silent two are tried at once, as from the beginning where flows are known
//     to be dead: each packet goes to both, until one answers.
const (
	// tryWaits is how long a port that is tried is waited for, or two times as long as the soonest
	// answer took, if that is longer.
	tryWaits  = 600 * time.Millisecond
	tryCopies = 3
	triesMost = 4
	triesRest = time.Minute
)

// Deads is what is known, on one network, of flows over UDP that are dead from their beginning. All
// that goes over UDP there has it together. A nil Deads knows nothing, and learns nothing.
type Deads struct {
	log  *slog.Logger
	keep func()

	mu sync.Mutex
	// seen is how many were seen lately, the last at at, and alive, how many that were gone on to
	// answered since.
	seen, alive int
	at          time.Time
}

const (
	// So many that were seen to be dead, each within deadsWithin of the one before, tell that it is
	// no chance: packets may have been lost, or the line have stood still for a moment. So many one
	// after another that were not tell that there are none any more. And it stands for deadFor.
	deadsTell   = 2
	deadsWithin = 10 * time.Minute
	deadsNone   = 64
	deadFor     = 24 * time.Hour
)

// Dead is what is kept of it between runs: when a flow was last seen to be dead, where some are.
type Dead struct {
	At time.Time `json:"at"`
}

// Stale reports whether it says nothing of now.
func (d Dead) Stale(now time.Time) bool { return now.Sub(d.At) >= deadFor }

// NewDeads returns a Deads that knows what was kept, if that is not stale. keep, if not nil, is
// called each time what is known changes.
func NewDeads(kept Dead, log *slog.Logger, keep func()) *Deads {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	d := &Deads{log: log, keep: keep}
	if !kept.Stale(time.Now()) {
		d.seen, d.at = deadsTell, kept.At
	}
	return d
}

// Known reports whether some flows are dead from their beginning there.
func (d *Deads) Known(now time.Time) bool {
	if d == nil {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.knownLocked(now)
}

func (d *Deads) knownLocked(now time.Time) bool {
	return d.seen >= deadsTell && now.Sub(d.at) < deadFor
}

// Learned is what is to be kept.
func (d *Deads) Learned() Dead {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen < deadsTell {
		return Dead{}
	}
	return Dead{At: d.at}
}

// Saw notes that nothing came on a flow where something did on another that was no older.
func (d *Deads) Saw(now time.Time) {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	was, before := d.knownLocked(now), d.at
	if !was && now.Sub(before) >= deadsWithin {
		d.seen = 0
	}
	d.seen, d.alive, d.at = min(d.seen+1, deadsTell), 0, now
	if !was && d.knownLocked(now) {
		d.log.Info("some of the flows over UDP that begin on this network are never answered: from now on a port is left only once the next has answered")
	}
	if d.keep != nil && d.knownLocked(now) && (!was || now.Sub(before) > time.Hour) {
		go d.keep()
	}
}

// answered notes that a port that was gone on to, or tried, did.
func (d *Deads) answered() {
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen == 0 {
		return
	}
	if d.alive++; d.alive < deadsNone {
		return
	}
	known := d.seen >= deadsTell
	d.seen, d.alive = 0, 0
	if known {
		d.log.Info("the flows over UDP that begin on this network are answered again, one as the other")
		if d.keep != nil {
			go d.keep()
		}
	}
}

// holding is what a Hopper that holds goes by, all of it under the Hopper's mu. The port in use
// was answered, or it was gone on to and was not yet: then before is the one before it, if that
// was, and there may be others beside it (tries).
type holding struct {
	deads *Deads
	// tries are those that are tried, or were gone on to and not answered, the one tried last, the
	// last. None was answered: the first that is takes the place of the one in use.
	tries []*flow
	// before was left at since: before it was stopped (fine), to be gone back to if the next does not
	// answer; or as it was silent, to be gone back to only if something comes on it after all.
	before *flow
	since  time.Time
	fine   bool
	// inRow is how many were tried one after another, beside one that answered, that did not; none
	// is before rests.
	inRow int
	rests time.Time
	// soonest is how soon a port was answered first, at the soonest.
	soonest time.Duration
	// second has the packets go first to the other of two that are both tried.
	second bool
}

// waits is how long a port that is tried is waited for.
func (o *holding) waits() time.Duration { return max(tryWaits, 2*o.soonest) }

// answers reports whether something came on f that may be for what went at at, or after.
func (o *holding) answers(f *flow, at int64) bool {
	return f.heard.Load() >= at+int64(o.soonest) && !f.unheard()
}

// goesLocked returns to which port the next packet goes, and too, to which besides, if any. Under
// h.mu.
func (h *Hopper) goesLocked(now time.Time) (f, too *flow) {
	o := h.hold
	f = h.on.Load()
	if b := o.before; b != nil {
		switch gone := now.Sub(o.since); {
		case gone >= oldKept:
			o.before = nil // nothing comes on it any more
		case gone >= o.waits() && (o.fine || o.answers(b, o.since.UnixNano())):
			f = h.backLocked(now)
		}
	} else if len(o.tries) > 0 && !f.unheard() {
		h.nextTryLocked(f, now)
	}
	if len(o.tries) == 0 && !now.Before(o.rests) && h.due(f, now, tryWaits) {
		switch {
		case !f.unheard() && o.deads.Known(now):
			h.tryLocked(now)
		case h.due(f, now, 0):
			if next := h.nextLocked(f, false); next != nil {
				if !f.unheard() {
					o.before, o.since, o.fine = f, now, true
				}
				h.leaveLocked(next, now)
				f = next
			}
		}
	}
	if n := len(o.tries); n > 0 {
		if last := o.tries[n-1]; f.unheard() || last.copies > 0 {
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

// nextTryLocked tries another port beside f, which is in use and was answered, where the last one
// that was tried had its time. Under h.mu.
func (h *Hopper) nextTryLocked(f *flow, now time.Time) {
	o := h.hold
	began := o.tries[len(o.tries)-1].began.Load()
	if began == 0 || now.UnixNano()-began < int64(o.waits()) || !o.answers(f, max(began, f.back.Load())) {
		return // where nothing comes on f either it says nothing of the other
	}
	o.deads.Saw(now)
	if o.inRow++; o.inRow < triesMost {
		h.tryLocked(now)
		return
	}
	o.inRow, o.rests, o.tries = 0, now.Add(triesRest), nil
	h.tidyLocked()
}

// backLocked goes back to the port before the one in use, on which nothing came, and tries
// another beside it; what was not answered may be yet. Under h.mu.
func (h *Hopper) backLocked(now time.Time) *flow {
	o, f := h.hold, h.on.Load()
	b := o.before
	b.back.Store(now.UnixNano())
	b.said = h.said
	h.on.Store(b)
	o.before, o.tries = nil, append(o.tries, f)
	h.tryLocked(now)
	return b
}

// heardLocked takes that something came on f for the first time. Under h.mu.
func (h *Hopper) heardLocked(f *flow, now time.Time) {
	o, on := h.hold, h.on.Load()
	took := now.UnixNano() - f.began.Load()
	if o.soonest == 0 || took < int64(o.soonest) {
		o.soonest = time.Duration(took)
	}
	i := slices.Index(o.tries, f)
	if f != on && i < 0 {
		if o.before != nil && f.number > o.before.number {
			o.before = nil // one of several that were gone on to since, and left again
			h.tidyLocked()
		}
		return
	}
	for _, t := range append(o.tries, on) {
		if t != f && t.unheard() && t.began.Load() != 0 && now.UnixNano()-t.began.Load() >= took+int64(o.waits()) {
			o.deads.Saw(now)
			break
		}
	}
	switch {
	case f == on:
	case on.unheard():
		h.on.Store(f) // one of two that were tried at once
	default:
		h.leaveLocked(f, now)
	}
	f.said = h.said
	o.before, o.tries, o.inRow = nil, nil, 0
	o.deads.answered()
	h.tidyLocked()
}

// leaveLocked has next be the port in use in the place of one that the network did not stop. Under
// h.mu.
func (h *Hopper) leaveLocked(next *flow, now time.Time) {
	h.on.Store(next)
	h.meter.Moved()
	h.limits.left(now, h.fastLocked(now))
	h.tidyLocked()
}

// stoppedLocked goes on from f, on which nothing comes any more. Under h.mu.
func (h *Hopper) stoppedLocked(f *flow, now time.Time) {
	o := h.hold
	o.inRow, o.rests = 0, time.Time{}
	if o.before != nil && o.fine && now.Sub(o.since) < oldKept {
		h.backLocked(now)
		return
	}
	next, two := h.nextLocked(f, true), h.nextLocked(f, true)
	if next == nil {
		return // no other socket can be opened
	}
	if f.unheard() {
		o.tries = append(o.tries, f)
	} else {
		o.before, o.since, o.fine = f, now, false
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
