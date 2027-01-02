// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"slices"
	"sync"
)

// packetQueue holds the packets that a link was given (WriteTo) until they can go: the
// client's with a query, the server's of one client with an answer. A session over the link
// has none, but is itself what the link has its packets from, at the moment that one can go
// (transport.Drawer): then nothing waits here. It is a transport.Source, and what comes for
// whoever gives it packets goes to come.
type packetQueue struct {
	mu    sync.Mutex
	data  [][]byte
	limit int // beyond it the oldest is dropped
	wake  func()
	come  func(p []byte)
}

func newPacketQueue(limit int, come func(p []byte)) *packetQueue {
	return &packetQueue{limit: limit, come: come}
}

// WakeWith implements transport.Source.
func (q *packetQueue) WakeWith(wake func()) {
	q.mu.Lock()
	q.wake = wake
	q.mu.Unlock()
}

// Input implements transport.Source.
func (q *packetQueue) Input(p []byte) bool {
	q.come(p)
	return true
}

// push puts a copy of p in the queue.
func (q *packetQueue) push(p []byte) {
	q.mu.Lock()
	q.data = append(q.data, slices.Clone(p))
	if len(q.data) > q.limit {
		q.data = q.data[1:]
	}
	wake := q.wake
	q.mu.Unlock()
	if wake != nil {
		wake()
	}
}

// Next implements transport.Source: the oldest packet that room is enough for. What does not
// fit waits for an answer with more, and holds up nothing behind it.
func (q *packetQueue) Next(room int, _ bool) []byte {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, p := range q.data {
		if len(p) <= room {
			q.data = slices.Delete(q.data, i, i+1)
			return p
		}
	}
	return nil
}

// Waits implements transport.Source.
func (q *packetQueue) Waits() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.data) > 0
}

// poke puts a token in c, if it holds none.
func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}
