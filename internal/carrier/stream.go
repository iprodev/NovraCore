// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// streamConns is the most connections kept to one resolver, and
	// pipelineDepth the queries under way on each before another is
	// opened. A resolver may answer the queries of a connection strictly
	// in order, so a few connections keep one slow answer from holding up
	// all the others.
	streamConns   = 4
	pipelineDepth = 8
	// writeTimeout bounds writing one query.
	writeTimeout = 5 * time.Second

	// A connection on which nothing at all has come since a query was
	// sent over it, lostAfter ago, is lost, though no one said so (as
	// after a change of network, or a middlebox that forgot it): two
	// round trips and the server's hold, within these bounds.
	lostAtLeast = 2500 * time.Millisecond
	lostAtMost  = 4 * time.Second
)

// ErrConnLost reports a query whose connection to the resolver was lost
// with it on it, and the connection it was sent again on too, or that
// could not be made: one to send at once to another resolver.
var ErrConnLost = errors.New("carrier: connection to resolver lost")

// streamClient speaks DNS over TCP or TLS (RFC 7766, RFC 7858): messages
// with a two-byte length in front, many queries under way on each
// connection, answers in any order.
type streamClient struct {
	connect func(context.Context) (net.Conn, error)

	ctx    context.Context // done when the client is closed
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu     sync.Mutex
	conns  []*streamConn // connecting or connected
	closed bool
	srtt   time.Duration // smoothed round trip of its answers
}

// newStreamClient returns a client for a resolver that connect reaches,
// with or without TLS.
func newStreamClient(connect func(context.Context) (net.Conn, error)) *streamClient {
	c := &streamClient{connect: connect}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	return c
}

func (c *streamClient) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	q, err := parseQuestion(query)
	if err != nil {
		return nil, 0, fmt.Errorf("carrier: query: %w", err)
	}
	// Resolvers close idle connections, and that is only noticed when the
	// connection is used again; connections are lost, too. A query that
	// loses its connection is therefore sent once more at once, on another;
	// when that is lost as well, or cannot be made, it is the caller's to
	// send elsewhere (ErrConnLost).
	for attempt := 0; ; attempt++ {
		sc, err := c.acquire()
		if err != nil {
			return nil, 0, err
		}
		resp, rtt, err := sc.roundTrip(ctx, q, query, c.lostAfter())
		c.release(sc)
		switch {
		case err == nil:
			c.observe(rtt)
			return resp, rtt, nil
		case attempt > 0 && !errors.Is(err, ErrConnLost) && sc.dialErr != nil && ctx.Err() == nil:
			return nil, 0, fmt.Errorf("%w: %v", ErrConnLost, err)
		case !errors.Is(err, ErrConnLost) || attempt > 0:
			return resp, rtt, err
		}
	}
}

// observe takes an answer's round trip into the client's.
func (c *streamClient) observe(rtt time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.srtt == 0 {
		c.srtt = rtt
	} else {
		c.srtt += (rtt - c.srtt) / 8
	}
}

// lostAfter is how long a connection may bring nothing after a query went
// over it before it is lost.
func (c *streamClient) lostAfter() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return min(lostAtMost, max(lostAtLeast, 2*c.srtt+time.Second))
}

// acquire returns the connection with the fewest queries under way, opening
// another when all are busy and there is room for one.
func (c *streamClient) acquire() (*streamConn, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	var best *streamConn
	for _, sc := range c.conns {
		if best == nil || sc.load < best.load {
			best = sc
		}
	}
	if best == nil || (best.load >= pipelineDepth && len(c.conns) < streamConns) {
		best = c.open()
	}
	best.load++
	return best, nil
}

func (c *streamClient) release(sc *streamConn) {
	c.mu.Lock()
	sc.load--
	c.mu.Unlock()
}

// open starts a connection. Queries may be handed to it at once; they wait
// until it is ready. The caller holds c.mu.
func (c *streamClient) open() *streamConn {
	sc := &streamConn{
		ready:   make(chan struct{}),
		lost:    make(chan struct{}),
		pending: make(map[uint16]*call),
	}
	c.conns = append(c.conns, sc)
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		conn, err := c.dial()
		if err != nil {
			sc.dialErr = err
			c.forget(sc)
			close(sc.ready)
			return
		}
		sc.conn = conn
		stop := context.AfterFunc(c.ctx, func() { conn.Close() })
		defer stop()
		close(sc.ready)

		sc.readLoop()
		// Forget the connection before announcing its loss, so that a
		// query sent again cannot be handed the same one.
		c.forget(sc)
		conn.Close()
		close(sc.lost)
	}()
	return sc
}

func (c *streamClient) dial() (net.Conn, error) {
	ctx, cancel := context.WithTimeout(c.ctx, dialTimeout)
	defer cancel()
	return c.connect(ctx)
}

func (c *streamClient) forget(sc *streamConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, other := range c.conns {
		if other == sc {
			c.conns = append(c.conns[:i], c.conns[i+1:]...)
			return
		}
	}
}

func (c *streamClient) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.cancel()
	c.wg.Wait()
	return nil
}

// streamConn is one connection to the resolver.
type streamConn struct {
	// load counts the queries handed to this connection; it is guarded by
	// the client's mutex.
	load int

	ready   chan struct{} // closed once conn or dialErr is set
	conn    net.Conn
	dialErr error
	lost    chan struct{} // closed when the connection is gone

	writeMu sync.Mutex
	// lastRead is when the last message arrived, in Unix nanoseconds.
	lastRead atomic.Int64

	mu      sync.Mutex
	pending map[uint16]*call
}

// call is one query waiting for its answer.
type call struct {
	q    question // with the ID used on this connection
	done chan []byte
}

func (sc *streamConn) roundTrip(ctx context.Context, q question, query []byte, lostAfter time.Duration) ([]byte, time.Duration, error) {
	select {
	case <-sc.ready:
	case <-ctx.Done():
		return nil, 0, contextError(ctx)
	}
	if sc.dialErr != nil {
		return nil, 0, sc.dialErr
	}

	// The caller's IDs may repeat among the queries under way, so each
	// query gets an ID that is free on this connection.
	c := sc.register(q)
	defer sc.unregister(c)

	frame := make([]byte, 2, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	frame = append(frame, query...)
	binary.BigEndian.PutUint16(frame[2:], c.q.id)

	start := time.Now()
	if err := sc.write(frame); err != nil {
		<-sc.lost
		return nil, 0, ErrConnLost
	}
	// Nothing at all coming over the connection after this query is how
	// a connection lost without a word shows: then it is closed, and
	// every query on it is sent again, this one too.
	lost := time.AfterFunc(lostAfter, func() {
		if sc.lastRead.Load() < start.UnixNano() {
			sc.conn.Close()
		}
	})
	defer lost.Stop()
	select {
	case resp := <-c.done:
		binary.BigEndian.PutUint16(resp, q.id)
		return resp, time.Since(start), nil
	case <-sc.lost:
		return nil, 0, ErrConnLost
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && sc.lastRead.Load() < start.UnixNano() {
			// Not a single message arrived while this answer was
			// awaited. The connection may well be dead without anyone
			// having said so, as after a change of network; drop it
			// rather than send more queries into it.
			sc.conn.Close()
		}
		return nil, 0, contextError(ctx)
	}
}

func (sc *streamConn) register(q question) *call {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	for {
		q.id = uint16(rand.Uint32())
		if _, taken := sc.pending[q.id]; !taken {
			break
		}
	}
	c := &call{q: q, done: make(chan []byte, 1)}
	sc.pending[q.id] = c
	return c
}

func (sc *streamConn) unregister(c *call) {
	sc.mu.Lock()
	if sc.pending[c.q.id] == c {
		delete(sc.pending, c.q.id)
	}
	sc.mu.Unlock()
}

// write sends one framed query. A failed write closes the connection, which
// the reader then reports as lost.
func (sc *streamConn) write(frame []byte) error {
	sc.writeMu.Lock()
	defer sc.writeMu.Unlock()
	now := time.Now()
	sc.conn.SetWriteDeadline(now.Add(writeTimeout))
	sc.conn.SetReadDeadline(now.Add(idleTimeout))
	_, err := sc.conn.Write(frame)
	if err != nil {
		sc.conn.Close()
	}
	return err
}

// readLoop hands answers to their queries until the connection fails or
// has been idle for too long.
func (sc *streamConn) readLoop() {
	r := bufio.NewReader(sc.conn)
	sc.conn.SetReadDeadline(time.Now().Add(idleTimeout))
	var size [2]byte
	for {
		if _, err := io.ReadFull(r, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, msg); err != nil {
			return
		}
		now := time.Now()
		sc.lastRead.Store(now.UnixNano())
		sc.conn.SetReadDeadline(now.Add(idleTimeout))
		sc.deliver(msg)
	}
}

func (sc *streamConn) deliver(msg []byte) {
	if len(msg) < 2 {
		return
	}
	id := binary.BigEndian.Uint16(msg)
	sc.mu.Lock()
	c := sc.pending[id]
	if c != nil && c.q.matches(msg) {
		delete(sc.pending, id)
	} else {
		c = nil
	}
	sc.mu.Unlock()
	if c != nil {
		c.done <- msg
	}
}
