// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"slices"
	"time"
)

// A client that asks the tunnel's server itself has a session with more under way than
// others have, as much as the line takes (session.follow); and where that way ends in the
// middle of a download, all of it is to go through resolvers, at some fifty answers a second.
// So for it, and for itselfOrders after it last did, the server's queue is another (order):
//
//   - The segments wait by their numbers: one sent again goes before those after it. What
//     was lost with the way does not wait for all that is of no use before it.
//   - One that waits already stays as it is when it is sent again. Its header says when it
//     was written, by which the session knows how long one takes to go and be acknowledged,
//     and sends less of them again.
//   - In the room that is left of an answer none gets past one that does not fit it. A small
//     one ahead of a windowful would be acknowledged first, and the session take all that is
//     before it for lost.
//   - What is known to have arrived is dropped (arrived). When the way ends most of what
//     waits has: it was the acknowledgements that were lost.
//   - Once the client asks through resolvers, one that went and is not acknowledged, though
//     some that went after it are, goes again. The session would wait for its time, which
//     has doubled with each time that it was sent again and only waited here, and is seconds
//     by then; and all that comes after it waits at the client as long. While the client
//     asks the server itself it is the client that asks again for what is lost.
//
// A packet of several segments, small ones, is taken as the last of them.

// went is a segment that went and is not known to have arrived.
type went struct {
	queued
	at time.Time
	// passed is how many packets said of one that went after it that it arrived.
	passed int
}

const (
	// orderPassed is after how many of those one is lost: resolvers of different delays put
	// some out of order.
	orderPassed = 4
	// orderWaits is for how long after one went the session's sending it again adds nothing.
	orderWaits = time.Second
)

// order has the segments wait by their numbers from now on, or as they come; and again, that
// those that are lost go again.
func (q *packetQueue) order(inOrder, again bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.inOrder, q.again = inOrder, again; !again {
		q.went = nil
	}
}

// there reports whether the segment key waits, or went a moment ago; q.mu is held.
func (q *packetQueue) there(key uint64) bool {
	if slices.ContainsFunc(q.data, func(o queued) bool { return o.keyed && o.key == key }) {
		return true
	}
	return slices.ContainsFunc(q.went, func(w went) bool { return w.key == key && time.Since(w.at) < orderWaits })
}

// insert puts o in its place, a segment before the first after it, anything else last. A
// windowful of segments, each of them once, may wait, and as many others; q.mu is held.
func (q *packetQueue) insert(o queued) {
	at := -1
	if o.keyed {
		at = slices.IndexFunc(q.data, func(other queued) bool { return other.keyed && other.key > o.key })
	}
	if at < 0 {
		at = len(q.data)
	}
	q.data = slices.Insert(q.data, at, o)
	if len(q.data) > 2*q.limit {
		q.dropped++
		q.data = q.data[1:]
	}
}

// goes notes that o goes; q.mu is held.
func (q *packetQueue) goes(o queued) {
	q.went = slices.DeleteFunc(q.went, func(w went) bool { return w.key == o.key })
	q.went = append(q.went, went{queued: o, at: time.Now()})
	if len(q.went) > 2*q.limit {
		q.went = q.went[1:]
	}
}

// arrived notes what p, a packet from the far end, says arrived, by acks.
func (q *packetQueue) arrived(p []byte, acks func(p []byte, key uint64) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.inOrder || acks == nil {
		return
	}
	q.data = slices.DeleteFunc(q.data, func(o queued) bool { return o.keyed && acks(p, o.key) })
	last := -1
	for i := range q.went {
		if acks(p, q.went[i].key) {
			last, q.went[i].p = i, nil
		}
	}
	kept := q.went[:0]
	for i, w := range q.went {
		switch {
		case w.p == nil:
			continue
		case i < last:
			w.passed++
		}
		if w.passed >= orderPassed {
			q.insert(w.queued)
			poke(q.ready)
			continue
		}
		kept = append(kept, w)
	}
	clear(q.went[len(kept):])
	q.went = kept
}
