// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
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
//     header;
//   - packets of nothing but acknowledgements go before the others;
//   - and, as without, when the queue is full the oldest packet is
//     dropped, not the newest.
type packetQueue struct {
	mu       sync.Mutex
	acks     []queued
	data     []queued
	seq      uint64
	limit    int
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
	seq   uint64
}

func newPacketQueue(limit int) *packetQueue {
	return &packetQueue{limit: limit, ready: make(chan struct{}, 1)}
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
		q.seq++
		q.acks = append(q.acks, queued{p: p, seq: q.seq})
	case c.Keyed && q.replace(c.Key, p):
	default:
		q.seq++
		q.data = append(q.data, queued{p: p, key: c.Key, keyed: c.Keyed, seq: q.seq})
	}
	for len(q.acks)+len(q.data) > q.limit {
		q.dropped++
		if len(q.data) == 0 || len(q.acks) > 0 && q.acks[0].seq < q.data[0].seq {
			q.acks = q.acks[1:]
		} else {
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
// there is one; q.mu is held.
func (q *packetQueue) replace(key uint64, p []byte) bool {
	for i := range q.data {
		if q.data[i].keyed && q.data[i].key == key {
			q.data[i].p = p
			q.replaced++
			return true
		}
	}
	return false
}

// take takes the next packet, nil if none waits.
func (q *packetQueue) take() []byte {
	return q.takeIf(nil)
}

// takeIf takes the next packet if fits says it fits, or fits is nil; it
// leaves it first in the queue otherwise.
func (q *packetQueue) takeIf(fits func([]byte) bool) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	from := &q.data
	if len(q.acks) > 0 {
		from = &q.acks
	}
	if len(*from) == 0 {
		return nil
	}
	p := (*from)[0].p
	if fits != nil && !fits(p) {
		return nil
	}
	(*from)[0] = queued{}
	*from = (*from)[1:]
	if len(q.acks)+len(q.data) > 0 {
		select {
		case q.ready <- struct{}{}:
		default:
		}
	}
	return p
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
