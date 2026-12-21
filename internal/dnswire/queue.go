// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"net"
	"sync"
	"time"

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
//     header;
//   - packets of nothing but acknowledgements go before the others;
//   - and, as without, when the queue is full the oldest packet is
//     dropped, not the newest.
//
// And where the session asks (OnLeave, Holds), it is told when each packet
// leaves, how long it waited, and whether a packet of a segment still
// waits: KCP then starts its timer to send a segment again when the
// segment has gone, not while it waits here, and does not send it again
// while it does.
type packetQueue struct {
	mu       sync.Mutex
	acks     []queued
	data     []queued
	seq      uint64
	limit    int
	classify func([]byte) transport.PacketClass
	// to is where the queue's packets go, for left; left is told of each
	// packet as it goes; keyed counts the waiting packets of each key.
	to    net.Addr
	left  func(to net.Addr, p []byte, waited time.Duration)
	keyed map[uint64]int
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
	seq   uint64
	at    time.Time
}

func newPacketQueue(limit int, to net.Addr) *packetQueue {
	return &packetQueue{limit: limit, to: to, ready: make(chan struct{}, 1), keyed: map[uint64]int{}}
}

// onLeave has left told of each packet as it goes (went).
func (q *packetQueue) onLeave(left func(to net.Addr, p []byte, waited time.Duration)) {
	q.mu.Lock()
	q.left = left
	q.mu.Unlock()
}

// holds reports whether a packet of key waits.
func (q *packetQueue) holds(key uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.keyed[key] > 0
}

// went is the packet of it, taken from the queue, as it goes: it waits no
// more, and left, if set, is told of it, and may change it. A packet taken
// is counted as waiting until it goes, or is dropped (drop): one kept for a
// roomier answer still waits.
func (q *packetQueue) went(it queued) []byte {
	q.mu.Lock()
	q.unkeyLocked(it)
	left := q.left
	q.mu.Unlock()
	if left != nil {
		left(q.to, it.p, time.Since(it.at))
	}
	return it.p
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
	now := time.Now()
	switch {
	case c.AckOnly:
		q.seq++
		q.acks = append(q.acks, queued{p: p, seq: q.seq, at: now})
	case c.Keyed && q.replace(c.Key, p, now):
	default:
		q.seq++
		q.data = append(q.data, queued{p: p, key: c.Key, keyed: c.Keyed, seq: q.seq, at: now})
		if c.Keyed {
			q.keyed[c.Key]++
		}
	}
	for len(q.acks)+len(q.data) > q.limit {
		q.dropped++
		if len(q.data) == 0 || len(q.acks) > 0 && q.acks[0].seq < q.data[0].seq {
			q.acks = q.acks[1:]
		} else {
			q.unkeyLocked(q.data[0])
			q.data = q.data[1:]
		}
	}
	q.mu.Unlock()
	select {
	case q.ready <- struct{}{}:
	default:
	}
}

// replace puts p in the place of the waiting copy of the segment key, if
// there is one, as put at now; q.mu is held.
func (q *packetQueue) replace(key uint64, p []byte, now time.Time) bool {
	if q.keyed[key] == 0 {
		return false
	}
	for i := range q.data {
		if q.data[i].keyed && q.data[i].key == key {
			q.data[i].p, q.data[i].at = p, now
			q.replaced++
			return true
		}
	}
	return false
}

// drop is that it, taken from the queue, will not go.
func (q *packetQueue) drop(it queued) {
	q.mu.Lock()
	q.unkeyLocked(it)
	q.mu.Unlock()
}

// unkeyLocked counts it no more among the waiting packets of its key; q.mu
// is held.
func (q *packetQueue) unkeyLocked(it queued) {
	if !it.keyed {
		return
	}
	if q.keyed[it.key]--; q.keyed[it.key] <= 0 {
		delete(q.keyed, it.key)
	}
}

// take takes the next packet, if one waits: give it to went as it goes.
func (q *packetQueue) take() (queued, bool) {
	return q.takeIf(nil)
}

// takeIf takes the next packet if fits says it fits, or fits is nil; it
// leaves it first in the queue otherwise.
func (q *packetQueue) takeIf(fits func([]byte) bool) (queued, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	from := &q.data
	if len(q.acks) > 0 {
		from = &q.acks
	}
	if len(*from) == 0 {
		return queued{}, false
	}
	it := (*from)[0]
	if fits != nil && !fits(it.p) {
		return queued{}, false
	}
	(*from)[0] = queued{}
	*from = (*from)[1:]
	if len(q.acks)+len(q.data) > 0 {
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
	return it, true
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
