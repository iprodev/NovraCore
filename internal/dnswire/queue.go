// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"slices"
	"sync"

	"github.com/iprodev/novracore/internal/transport"
)

// packetQueue holds the packets waiting to go: the client's for a query,
// the server's of one client for an answer. A way over DNS carries as many
// queries a second as its budget lets, often fewer than the session over
// it writes packets, and its session takes a packet as sent once it is
// put here: a segment not acknowledged in time is written again while its
// first copy still waits, and copies of the same segments would fill the
// queue ahead of what is new, the acknowledgements most. So, where the
// session says what its packets are (ClassifyWith):
//
//   - a packet that sends again a segment still waiting takes that
//     copy's place: it goes when the copy would have, with the newer
//     header. At the server two copies may wait, and the newer one's
//     place is taken, while the client marks its queries as ones that may
//     come twice (transport.Twinner), as over a line that loses much:
//     there the second copy going too brings a download on more than the
//     answer it takes would; over a good line it would only take one;
//   - packets of nothing but acknowledgements go before the others where
//     an answer takes them (takeFit); of the client's queries, while both
//     wait, every other one is the others' (take): what the user sends is
//     not held up by what they receive;
//   - each of the two has its own room, in which, when it is full, the
//     oldest packet is dropped, not the newest: acknowledgements never put
//     out data;
//   - and for a client that asks the server itself, or did a moment ago,
//     whose session has more under way (session.follow), a segment sent
//     again goes before those that come after it (inOrder): where that way
//     ends in the middle of a download, what was lost on it does not wait
//     for all that is of no use before it. One that waits is dropped once it
//     is known to have arrived (arrived): then most of what waits has, and
//     it was only the acknowledgements that were lost. And while the client
//     asks the server itself, one stays as it is when it is sent again: its
//     header says when it was sent, by which the session knows how long the
//     way takes, and sends less of it again.
type packetQueue struct {
	mu       sync.Mutex
	acks     []queued
	data     []queued
	limit    int  // of data; acknowledgements have half as many
	copies   int  // of one segment that may wait (allow)
	inOrder  bool // the segments wait by their numbers (order)
	asItIs   bool // and one that waits stays as it is when it is sent again
	acked    bool // the last packet taken by take was acknowledgements
	classify func([]byte) transport.PacketClass
	// ready holds a token while a packet may be waiting: a taker that
	// found none waits on it.
	ready chan struct{}
	// put, replaced and dropped count packets: for the bench's state.
	put, replaced, dropped uint64
}

type queued struct {
	p     []byte
	key   uint64
	keyed bool
}

func newPacketQueue(limit int) *packetQueue {
	return &packetQueue{limit: limit, copies: 1, ready: make(chan struct{}, 1)}
}

// allow has up to copies of one segment wait from now on.
func (q *packetQueue) allow(copies int) {
	q.mu.Lock()
	q.copies = copies
	q.mu.Unlock()
}

// order has the segments wait by their numbers from now on, or as they come; and one that
// waits stay as it is when it is sent again (asItIs), or have the newer header.
func (q *packetQueue) order(inOrder, asItIs bool) {
	q.mu.Lock()
	q.inOrder, q.asItIs = inOrder, asItIs
	q.mu.Unlock()
}

// arrived drops the segments that wait by their numbers here and that p, a packet from the
// far end, says arrived.
func (q *packetQueue) arrived(p []byte, acks func(p []byte, key uint64) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.inOrder && acks != nil {
		q.data = slices.DeleteFunc(q.data, func(o queued) bool { return o.keyed && acks(p, o.key) })
	}
}

// classifyWith has the queue know its packets by classify.
func (q *packetQueue) classifyWith(classify func([]byte) transport.PacketClass) {
	q.mu.Lock()
	q.classify = classify
	q.mu.Unlock()
}

// push puts a copy of p in the queue.
func (q *packetQueue) push(p []byte) {
	p = append([]byte(nil), p...)
	q.mu.Lock()
	q.put++
	var c transport.PacketClass
	if q.classify != nil {
		c = q.classify(p)
	}
	switch {
	case c.AckOnly:
		q.acks = append(q.acks, queued{p: p})
		if len(q.acks) > max(q.limit/2, 1) {
			q.dropped++
			q.acks = q.acks[1:]
		}
	case c.Keyed && q.replace(c.Key, p):
	default:
		at := -1
		if q.inOrder && c.Keyed {
			at = slices.IndexFunc(q.data, func(o queued) bool { return o.keyed && o.key > c.Key })
		}
		if at < 0 {
			at = len(q.data)
		}
		q.data = slices.Insert(q.data, at, queued{p: p, key: c.Key, keyed: c.Keyed})
		limit := q.limit
		if q.inOrder {
			limit *= 2 // a windowful of segments, each once, and what is none; the first is needed most
		}
		if len(q.data) > limit {
			q.dropped++
			q.data = q.data[1:]
		}
	}
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// replace puts p in the place of the newest waiting copy of the segment
// key, if as many wait as may; q.mu is held.
func (q *packetQueue) replace(key uint64, p []byte) bool {
	newest, waiting := 0, 0
	for i := range q.data {
		if q.data[i].keyed && q.data[i].key == key {
			newest = i
			waiting++
		}
	}
	if waiting == 0 || waiting < q.copies && !q.inOrder {
		return false
	}
	if !q.asItIs {
		q.data[newest].p = p
	}
	q.replaced++
	return true
}

// take takes the next packet, nil if none waits: acknowledgements and the
// others in turn while both wait, each the oldest first.
func (q *packetQueue) take() []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	from := &q.data
	if len(q.acks) > 0 && (len(q.data) == 0 || !q.acked) {
		from = &q.acks
	}
	if len(*from) == 0 {
		return nil
	}
	q.acked = from == &q.acks
	return q.takeAt(from, 0)
}

// takeIf takes the packet next in line, acknowledgements first, if fits says
// it fits; nil if it does not, or none waits.
func (q *packetQueue) takeIf(fits func([]byte) bool) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	from := &q.data
	if len(q.acks) > 0 {
		from = &q.acks
	}
	if len(*from) == 0 || !fits((*from)[0].p) {
		return nil
	}
	return q.takeAt(from, 0)
}

// takeFit takes the oldest packet that fits says fits, of acknowledgements
// first, nil if none does: what does not fit stays where it is, and holds
// up nothing behind it.
//
// Where the segments wait by their numbers one does hold up those behind it, but for the
// first of an answer: a small one that got ahead of a windowful in the room left over
// would be acknowledged before it, and the session take all that for lost.
func (q *packetQueue) takeFit(fits func([]byte) bool, first bool) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, from := range []*[]queued{&q.acks, &q.data} {
		for i := range *from {
			if fits((*from)[i].p) {
				return q.takeAt(from, i)
			}
			if q.inOrder && !first {
				break
			}
		}
	}
	return nil
}

// takeAt takes the packet at i of from, one of the queue's two; q.mu is
// held.
func (q *packetQueue) takeAt(from *[]queued, i int) []byte {
	p := (*from)[i].p
	if i == 0 {
		(*from)[0] = queued{}
		*from = (*from)[1:]
	} else {
		*from = slices.Delete(*from, i, i+1)
	}
	if len(q.acks)+len(q.data) > 0 {
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
	return p
}

// waiting is how many packets wait that are more than acknowledgements.
func (q *packetQueue) waiting() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.data)
}

// len is how many packets wait.
func (q *packetQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.acks) + len(q.data)
}

// counts are the packets put, those that took a waiting copy's place,
// and those dropped.
func (q *packetQueue) counts() (put, replaced, dropped uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.put, q.replaced, q.dropped
}
