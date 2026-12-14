// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"net"
	"os"
	"sync"
	"time"
)

// queueConn is a socket's packets from one peer as a socket of their
// own: what is put in is read, what is written goes to the peer.
type queueConn struct {
	out  func([]byte) (int, error)
	addr net.Addr
	in   chan []byte

	mu     sync.Mutex
	rd     time.Time
	moved  chan struct{} // closed when the read deadline moves
	once   sync.Once
	closed chan struct{}
}

func newQueueConn(out func([]byte) (int, error), addr net.Addr) *queueConn {
	return &queueConn{out: out, addr: addr, in: make(chan []byte, 256), moved: make(chan struct{}), closed: make(chan struct{})}
}

// put hands a packet to the reader; it is dropped if too many wait.
func (q *queueConn) put(p []byte) {
	select {
	case q.in <- append([]byte(nil), p...):
	default:
	}
}

func (q *queueConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		q.mu.Lock()
		rd, moved := q.rd, q.moved
		q.mu.Unlock()
		var timeout <-chan time.Time
		var t *time.Timer
		if !rd.IsZero() {
			d := time.Until(rd)
			if d <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			t = time.NewTimer(d)
			timeout = t.C
		}
		select {
		case p := <-q.in:
			if t != nil {
				t.Stop()
			}
			return copy(b, p), q.addr, nil
		case <-q.closed:
			if t != nil {
				t.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-moved:
			if t != nil {
				t.Stop()
			}
		}
	}
}

func (q *queueConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-q.closed:
		return 0, net.ErrClosed
	default:
	}
	return q.out(b)
}

func (q *queueConn) Close() error {
	q.once.Do(func() { close(q.closed) })
	return nil
}

func (q *queueConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (q *queueConn) SetDeadline(t time.Time) error { return q.SetReadDeadline(t) }

func (q *queueConn) SetReadDeadline(t time.Time) error {
	q.mu.Lock()
	q.rd = t
	close(q.moved)
	q.moved = make(chan struct{})
	q.mu.Unlock()
	return nil
}

func (q *queueConn) SetWriteDeadline(time.Time) error { return nil }
