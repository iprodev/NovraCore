// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"
)

// A session that can move (noise.Resume agreed in the handshake) does not
// run smux over the Noise channel of one way. It runs it over a durable
// connection, which the ways carry one after another: what one end writes
// reaches the other in order and once, whichever way carries it, and a way
// that is lost costs a wait, not the session.
//
// Over each way's Noise channel the two ends speak in frames: a type
// byte, a two-byte big-endian length, the payload. The client's first
// frame is a hello: a new session, or the one it names to be taken up
// again, with the bytes of it the client has received. The server
// answers with a welcome and the bytes it has received, and each end
// sends again what the other has not had. Bytes are acknowledged once
// read, and each end keeps what it wrote until then, up to a window: so
// what was written but not read on the way that was lost is not lost.
const (
	frameData    = 1 // bytes of the session
	frameAck     = 2 // 8 bytes: how much of the session has been read
	framePing    = 3 // asks for an ack
	frameClose   = 4 // the session is over
	frameHello   = 5 // the client's first: helloSize bytes
	frameWelcome = 6 // the server's first: welcomeSize bytes
)

const (
	helloVersion = 1
	helloResume  = 1 << 0 // take up the session the hello names

	helloSize   = 1 + 1 + idSize + 8
	welcomeSize = 1 + 8
	idSize      = 16

	welcomeNew     = 0 // a new session
	welcomeResumed = 1 // the session named, taken up again
	welcomeGone    = 2 // the session named is not known (any more)

	dataChunk = 16 << 10
	maxFrame  = 1<<16 - 1
)

// durableConfig sets how a durable connection waits and keeps.
type durableConfig struct {
	// window is how many bytes may be written and not yet read by the
	// far end; each end keeps them until they are. It is a bound on what
	// is kept, not the flow of the session: smux's own window per stream
	// holds a writer back long before, and smux must not be held up in a
	// write, where its writers can give their bytes up while it still
	// reads them (a stream's write deadline).
	window int
	// An ack is sent once ackStep bytes are read, or ackDelay after the
	// first byte not yet acknowledged.
	ackStep  int
	ackDelay time.Duration
	// pingEvery, if set, asks for an ack after that long without a word.
	pingEvery time.Duration
	// deadAfter gives a way up after that long without a word.
	deadAfter time.Duration
	// linger ends the session after that long without a way.
	linger time.Duration
}

// The client asks after the server when it has heard nothing for a while,
// and gives its way up sooner than the server, which waits longer for
// the client to come back than the client waits for a way.
var (
	clientDurable = durableConfig{
		window: 16 << 20, ackStep: 64 << 10, ackDelay: 20 * time.Millisecond,
		pingEvery: 10 * time.Second, deadAfter: 25 * time.Second, linger: 2 * time.Minute,
	}
	serverDurable = durableConfig{
		window: 16 << 20, ackStep: 64 << 10, ackDelay: 20 * time.Millisecond,
		deadAfter: 70 * time.Second, linger: 3 * time.Minute,
	}
)

// Why a durable connection or one of its ways ended.
var (
	errLingered = errors.New("session: no way to the server came back in time")
	errSilent   = errors.New("session: nothing heard on this way for too long")
	errMismatch = errors.New("session: the two ends do not agree on what they have had")
	errProtocol = errors.New("session: the far end broke the protocol")
	errGone     = errors.New("session: the server no longer has this session")
	errReplaced = errors.New("session: ended for a newer one of the same user")
)

// durable is the byte stream a session that can move runs over.
type durable struct {
	cfg durableConfig
	log *slog.Logger

	mu   sync.Mutex
	cond *sync.Cond

	// Written and not yet acknowledged: out[0] is byte number acked.
	out     []byte
	acked   uint64
	written uint64

	// Received and not yet read.
	in       []byte
	received uint64
	consumed uint64
	told     uint64    // consumed, as last told the far end
	since    time.Time // when consumed passed told

	cur        *way
	last       *way        // the way attached last, lost or not
	writing    int         // writes under way
	lost       *time.Timer // runs while there is no way
	closed     bool
	peerClosed bool
	err        error // what Read and Write fail with once closed

	onLost   func() // told, in its own goroutine, when a way is lost
	onClosed func()
}

// way is one way's connection carrying a durable connection.
type way struct {
	rw   io.ReadWriteCloser
	wake chan struct{}
	done chan struct{}
	once sync.Once

	// Under the durable's mu.
	detached  bool   // another way is being or has been attached
	sendPos   uint64 // the next byte to send on this way
	heard     time.Time
	pinged    time.Time
	pingAsked bool
}

func (c *way) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *way) end() {
	c.once.Do(func() {
		close(c.done)
		c.rw.Close()
	})
}

func newDurable(cfg durableConfig, log *slog.Logger) *durable {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	d := &durable{cfg: cfg, log: log}
	d.cond = sync.NewCond(&d.mu)
	return d
}

// newID returns a session's name.
func newID() ([idSize]byte, error) {
	var id [idSize]byte
	_, err := rand.Read(id[:])
	return id, err
}

// Read returns bytes of the session, in order, waiting for a way while
// there is none.
func (d *durable) Read(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.in) == 0 {
		switch {
		case d.peerClosed:
			return 0, io.EOF
		case d.closed:
			return 0, d.err
		}
		d.cond.Wait()
	}
	n := copy(p, d.in)
	d.in = d.in[n:]
	if len(d.in) == 0 {
		d.in = d.in[:0:0]
	}
	if d.consumed == d.told {
		d.since = time.Now()
	}
	d.consumed += uint64(n)
	if d.cur != nil {
		d.cur.kick()
	}
	return n, nil
}

// Write keeps p until the far end has read it, and sends it on the way
// there is, or the next one. It waits while the window is full.
func (d *durable) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writing++
	defer func() {
		d.writing--
		d.cond.Broadcast()
	}()
	for len(d.out) >= d.cfg.window && !d.closed {
		d.cond.Wait()
	}
	if d.closed {
		return 0, d.err
	}
	d.out = append(d.out, p...)
	d.written += uint64(len(p))
	if d.cur != nil {
		d.cur.kick()
	}
	return len(p), nil
}

// Close ends the session, telling the far end if a way is there.
func (d *durable) Close() error {
	d.closeWith(io.ErrClosedPipe, true)
	return nil
}

func (d *durable) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

func (d *durable) hasWay() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cur != nil
}

func (d *durable) setOnLost(f func()) {
	d.mu.Lock()
	d.onLost = f
	d.mu.Unlock()
}

// closeWith ends the session with err; bye tells the far end, on the way
// there is, so that it does not wait for this end to come back.
func (d *durable) closeWith(err error, bye bool) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed, d.err = true, err
	c := d.cur
	d.cur = nil
	if d.lost != nil {
		d.lost.Stop()
		d.lost = nil
	}
	bye = bye && !d.peerClosed
	onClosed := d.onClosed
	d.cond.Broadcast()
	// The writes under way give up their bytes before this returns: smux,
	// closed after this, may hand them back to their writers as soon as it
	// is, and they would be reused while still read here.
	for d.writing > 0 {
		d.cond.Wait()
	}
	d.mu.Unlock()
	if c != nil {
		if bye {
			sent := make(chan struct{})
			go func() {
				writeFrame(c.rw, frameClose, nil)
				close(sent)
			}()
			select {
			case <-sent:
			case <-time.After(2 * time.Second):
			}
		}
		c.end()
	}
	if onClosed != nil {
		onClosed()
	}
}

// prepare makes ready for another way: the one there is, if any, is let
// go, and nothing more is received until the next is attached. It returns
// how much of the session this end has received, for the far end to send
// the rest.
func (d *durable) prepare() (uint64, error) {
	d.mu.Lock()
	if d.closed {
		err := d.err
		d.mu.Unlock()
		return 0, err
	}
	c := d.cur
	d.cur = nil
	if d.last != nil {
		// What the last way read from now on is not taken: the far end
		// is told what was, and sends the rest again.
		d.last.detached = true
	}
	d.waitForWay()
	received := d.received
	d.mu.Unlock()
	if c != nil {
		c.end()
	}
	return received, nil
}

// attach makes rw the way that carries the session, from what the far end
// says it has received.
func (d *durable) attach(rw io.ReadWriteCloser, peerReceived uint64) (*way, error) {
	d.mu.Lock()
	if d.closed {
		err := d.err
		d.mu.Unlock()
		rw.Close()
		return nil, err
	}
	if peerReceived < d.acked || peerReceived > d.written {
		d.mu.Unlock()
		rw.Close()
		return nil, fmt.Errorf("%w: it has %d bytes, of %d to %d kept here", errMismatch, peerReceived, d.acked, d.written)
	}
	old := d.cur
	now := time.Now()
	c := &way{rw: rw, wake: make(chan struct{}, 1), done: make(chan struct{}), sendPos: peerReceived, heard: now, pinged: now}
	if d.last != nil {
		d.last.detached = true
	}
	d.cur, d.last = c, c
	if d.lost != nil {
		d.lost.Stop()
		d.lost = nil
	}
	if d.told < d.consumed {
		// What was read while there was no way is told on this one.
		d.since = now.Add(-d.cfg.ackDelay)
	}
	d.mu.Unlock()
	if old != nil {
		old.end()
	}
	go d.readLoop(c)
	go d.writeLoop(c)
	c.kick()
	return c, nil
}

// waitForWay starts the wait for the next way, if it has not started.
// Under mu.
func (d *durable) waitForWay() {
	if d.lost != nil || d.closed {
		return
	}
	var t *time.Timer
	t = time.AfterFunc(d.cfg.linger, func() {
		d.mu.Lock()
		mine := d.lost == t && d.cur == nil
		d.mu.Unlock()
		if mine {
			d.closeWith(errLingered, false)
		}
	})
	d.lost = t
}

// lose gives c up, if it is the way there is.
func (d *durable) lose(c *way, err error) {
	d.mu.Lock()
	if d.cur != c {
		d.mu.Unlock()
		c.end()
		return
	}
	d.cur = nil
	d.waitForWay()
	onLost := d.onLost
	closed := d.closed
	d.mu.Unlock()
	c.end()
	if closed {
		return
	}
	d.log.Debug("the way carrying the session was lost", "err", err)
	if onLost != nil {
		go onLost()
	}
}

func (d *durable) readLoop(c *way) {
	buf := make([]byte, maxFrame)
	for {
		typ, payload, err := readFrame(c.rw, buf)
		if err != nil {
			d.lose(c, err)
			return
		}
		d.mu.Lock()
		// A way that was lost, and not replaced, still gives what it
		// had read: its writer may have failed first, as when the far
		// end closed after saying so.
		if c.detached || d.closed {
			d.mu.Unlock()
			return
		}
		c.heard = time.Now()
		bad := false
		switch typ {
		case frameData:
			if len(d.in)+len(payload) > 2*d.cfg.window+maxFrame {
				bad = true
				break
			}
			d.in = append(d.in, payload...)
			d.received += uint64(len(payload))
			d.cond.Broadcast()
		case frameAck:
			if len(payload) != 8 {
				bad = true
				break
			}
			v := binary.BigEndian.Uint64(payload)
			if v < d.acked || v > d.written || v > c.sendPos {
				bad = true
				break
			}
			d.out = d.out[v-d.acked:]
			if len(d.out) == 0 {
				d.out = nil
			}
			d.acked = v
			d.cond.Broadcast()
		case framePing:
			c.pingAsked = true
			c.kick()
		case frameClose:
			d.peerClosed = true
			d.cond.Broadcast()
		case frameWelcome:
			// A new session's answer, which comes before its bytes.
			bad = len(payload) != welcomeSize || payload[0] != welcomeNew
		default:
			bad = true
		}
		d.mu.Unlock()
		if bad {
			d.log.Debug("the far end broke the protocol", "frame", typ, "size", len(payload))
			d.closeWith(errProtocol, true)
			return
		}
	}
}

func (d *durable) writeLoop(c *way) {
	data := make([]byte, 3+dataChunk)
	var ack [3 + 8]byte
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		for {
			d.mu.Lock()
			if d.cur != c {
				d.mu.Unlock()
				return
			}
			now := time.Now()
			sendAck := false
			if d.consumed > d.told && (c.pingAsked || d.consumed-d.told >= uint64(d.cfg.ackStep) || now.Sub(d.since) >= d.cfg.ackDelay) {
				sendAck = true
			} else if c.pingAsked {
				sendAck = true
			}
			if sendAck {
				ack[0] = frameAck
				binary.BigEndian.PutUint16(ack[1:], 8)
				binary.BigEndian.PutUint64(ack[3:], d.consumed)
				d.told, c.pingAsked = d.consumed, false
			}
			n := 0
			if off := c.sendPos - d.acked; c.sendPos >= d.acked && off < uint64(len(d.out)) {
				n = copy(data[3:], d.out[off:])
				c.sendPos += uint64(n)
			}
			ping := false
			if d.cfg.pingEvery > 0 && now.Sub(c.heard) >= d.cfg.pingEvery && now.Sub(c.pinged) >= d.cfg.pingEvery {
				ping, c.pinged = true, now
			}
			dead := now.Sub(c.heard) >= d.cfg.deadAfter
			d.mu.Unlock()
			if dead {
				d.lose(c, errSilent)
				return
			}
			if !sendAck && n == 0 && !ping {
				break
			}
			var err error
			if sendAck {
				_, err = c.rw.Write(ack[:])
			}
			if err == nil && n > 0 {
				data[0] = frameData
				binary.BigEndian.PutUint16(data[1:], uint16(n))
				_, err = c.rw.Write(data[:3+n])
			}
			if err == nil && ping {
				err = writeFrame(c.rw, framePing, nil)
			}
			if err != nil {
				d.lose(c, err)
				return
			}
		}
		timer.Reset(d.nextWake(c))
		select {
		case <-c.wake:
		case <-timer.C:
		case <-c.done:
			return
		}
	}
}

// nextWake is how long the writer of c may sleep: until an ack is due, a
// ping, or the way is to be given up.
func (d *durable) nextWake(c *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	next := d.cfg.deadAfter - now.Sub(c.heard)
	if d.cfg.pingEvery > 0 {
		next = min(next, d.cfg.pingEvery-now.Sub(c.heard), d.cfg.pingEvery-now.Sub(c.pinged))
	}
	if d.consumed > d.told {
		next = min(next, d.cfg.ackDelay-now.Sub(d.since))
	}
	return max(next, time.Millisecond)
}

// readFrame reads one frame into buf, which must hold maxFrame bytes.
func readFrame(r io.Reader, buf []byte) (byte, []byte, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:]))
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return hdr[0], buf[:n], nil
}

// writeFrame writes one frame in one write.
func writeFrame(w io.Writer, typ byte, payload []byte) error {
	if len(payload) > maxFrame {
		return errors.New("session: frame too long")
	}
	frame := make([]byte, 3+len(payload))
	frame[0] = typ
	binary.BigEndian.PutUint16(frame[1:], uint16(len(payload)))
	copy(frame[3:], payload)
	_, err := w.Write(frame)
	return err
}

// hello is the client's first frame.
type hello struct {
	resume   bool
	id       [idSize]byte
	received uint64
}

func writeHello(w io.Writer, h hello) error {
	var p [helloSize]byte
	p[0] = helloVersion
	if h.resume {
		p[1] = helloResume
	}
	copy(p[2:], h.id[:])
	binary.BigEndian.PutUint64(p[2+idSize:], h.received)
	return writeFrame(w, frameHello, p[:])
}

func readHello(r io.Reader) (hello, error) {
	buf := make([]byte, maxFrame)
	typ, p, err := readFrame(r, buf)
	if err != nil {
		return hello{}, err
	}
	if typ != frameHello || len(p) != helloSize || p[0] != helloVersion {
		return hello{}, errProtocol
	}
	var h hello
	h.resume = p[1]&helloResume != 0
	copy(h.id[:], p[2:])
	h.received = binary.BigEndian.Uint64(p[2+idSize:])
	return h, nil
}

func writeWelcome(w io.Writer, status byte, received uint64) error {
	var p [welcomeSize]byte
	p[0] = status
	binary.BigEndian.PutUint64(p[1:], received)
	return writeFrame(w, frameWelcome, p[:])
}

func readWelcome(r io.Reader) (status byte, received uint64, err error) {
	buf := make([]byte, maxFrame)
	typ, p, err := readFrame(r, buf)
	if err != nil {
		return 0, 0, err
	}
	if typ != frameWelcome || len(p) != welcomeSize || p[0] > welcomeGone {
		return 0, 0, errProtocol
	}
	return p[0], binary.BigEndian.Uint64(p[1:]), nil
}
