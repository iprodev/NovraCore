// SPDX-License-Identifier: AGPL-3.0-or-later

// Package short carries a stream over short connections: many, one after another and a
// few side by side, each of which takes a share of the stream and is let go before the
// network stops it.
//
// Some networks let the first packets of each connection over TCP through, a hundred and
// thirty of them or fifty, and then stop it without a word. A session that is made again
// each time finds out after seconds; and both ends send as much as there is on the one
// there is, so that most of it is lost with it. Here both ends know how much a connection
// is to carry, its share, and put no more on it; what is left goes on the next, which is
// ready.
//
// The stream is as one of TCP's: what one end writes the other reads, in order and once.
// Each piece goes with its place in it, on the oldest connection that has room, and what
// does not fit there on those after it at the same time. The far end says what it has,
// what came ahead of its order too, a moment after it came; a piece it does not have in
// time goes again on another connection, and the one it was on is used no more.
//
// The connections are made by the client's end, which says on each as it begins which
// stream it is of, its number, and its share (Hello); how many there are, and when another
// is made, is its caller's to see to (Stream.Need).
package short

import (
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/wire"
)

// What a connection's share is counted in: about bytes, of which a packet stands for
// Packet, both ways together. Beside its bytes each frame counts for perFrame, and for
// two packets at the least: one that carries little is a packet all the same, and another
// acknowledges it.
const (
	Packet   = 650
	perFrame = 300
	frameMin = 2 * Packet
)

// counts is what a frame counts for whose payload is n bytes.
func counts(n int) int { return max(frameHead+n+perFrame, frameMin) }

const (
	// Least is the least share that is worth a connection.
	Least = 5 << 10
	// A connection with less room than leastRoom takes no more, and is let go: by the client's
	// end closesAfter later, once all that went on it is known to have come, and by the
	// server's only where that did not, closesLate later, for closing it takes one packet
	// where the client does it and several where both do. What is said of what came may go a
	// little beyond its share (ackBeyond), for where every connection is full the far end
	// waits for that.
	leastRoom   = frameMin
	ackBeyond   = 1300
	closesAfter = 900 * time.Millisecond
	closesLate  = 4 * time.Second
	// One that is late is let go lateFor later: something may come on it still, which tells
	// whether the network stopped it.
	lateFor = 1500 * time.Millisecond
	// ackAfter is how long what came waits to be acknowledged, for what comes with it.
	ackAfter = 120 * time.Millisecond
	// A piece is late, and goes again, once lateLeast has passed since it went, or since
	// something that went with it was last known to have come, or lateTrips round trips
	// and lateMore, whichever is longer.
	// On a line that is slow for a while it may take as long again as it lately did, but
	// no more than lateMost.
	lateLeast = 700 * time.Millisecond
	lateMore  = 240 * time.Millisecond
	lateMost  = 5 * time.Second
	lateTrips = 4
	// Where nothing at all came since, the line may be standing still: connections are
	// found late one after another then, one each blindEvery, and once something comes
	// again each has its time anew.
	blindEvery = 200 * time.Millisecond
	// And while nothing comes, no more than waryMost is under way on each: where the network
	// stops one far sooner than its share says, there is room for the far end's word of it.
	waryMost = 8 << 10
	// The others there are may be stopped too then, as those are that a network lets live
	// for so long: they are in doubt until something comes on one of them. Others are made
	// in their stead, and once one could be, those are left (leaveDoubted, soonLate).
	// Ready is how many connections there are to be with room at the least. For each
	// whose room was used up within usedLately, or within twice as long as one takes to be
	// made, there are to be moreEach more, Most at the most. One is enough while nothing
	// but small words, of less than busyFrom bytes, went or came for idleAfter: the others
	// are let go in their time, and the device's radio sleeps.
	Ready      = 3
	Most       = 12
	moreEach   = 2
	usedLately = 1200 * time.Millisecond
	busyFrom   = 512
	idleAfter  = 30 * time.Second
	// A connection that nothing goes on is as good as new for freshFor; the client's end
	// lets one go then that nothing went on yet, and the server's one on which nothing
	// came for staleFor.
	freshFor = 55 * time.Second
	staleFor = 150 * time.Second
	// One that the far end ends within barrenFor, with nothing having come on it, is no
	// connection.
	barrenFor = 2 * time.Second
	// connsMost is how many connections a stream has at the most.
	connsMost = 64
	// unsentMost is how much is taken from the writer ahead of the connections that are
	// to carry it, and window how much may be under way.
	unsentMost = 64 << 10
	window     = 2 << 20
	// pieceMost is the most that goes in a frame: what came of one before its connection was
	// stopped is of no use. rangesMost is how many ranges ahead of the order an
	// acknowledgement tells of, and earlyMost how many pieces there may be ahead of it: far
	// more than fit in the shares of connsMost connections.
	pieceMost  = 8 << 10
	rangesMost = 32
	earlyMost  = 1 << 15
	// tellsFor is for how long the far end is told, with each acknowledgement, that a
	// connection was late.
	tellsFor = 2 * time.Second
	// slept: a clock on the wall that went on so much longer than the machine's own says
	// that it slept.
	slept = 5 * time.Second
)

// The frames: a type byte, a two-byte big-endian length, the payload.
const (
	frameData    = 1 // 8 bytes: where in the stream; then its bytes
	frameAck     = 2 // what this end has (appendAck)
	frameClose   = 3 // 8 bytes: how many there are in all; the stream ends
	frameWelcome = 4 // the server's answer to a hello: status, and what follows
	frameAckWith = 5 // frameAck, with more behind it in one piece: it counts for its bytes alone
	frameHead    = 3
)

// HelloSize is the size of a hello as it is written.
const HelloSize = 1 + IDSize + 4 + 4 + 2

// IDSize is the size of a stream's name.
const IDSize = 16

const helloVersion = 1

// Hello is what the client's end says first on each connection.
type Hello struct {
	ID    [IDSize]byte // the stream
	N     uint32       // the connection's number among the stream's, from 1
	Share uint32       // its share, of both ends together
	RTT   time.Duration
}

// Append appends h as it is written.
func (h Hello) Append(b []byte) []byte {
	b = append(b, helloVersion)
	b = append(b, h.ID[:]...)
	b = binary.BigEndian.AppendUint32(b, h.N)
	b = binary.BigEndian.AppendUint32(b, h.Share)
	return binary.BigEndian.AppendUint16(b, uint16(min(max(h.RTT.Milliseconds(), 0), 1<<16-1)))
}

var errHello = errors.New("short: this is no hello")

// ReadHello reads a hello.
func ReadHello(p []byte) (h Hello, err error) {
	if len(p) < HelloSize || p[0] != helloVersion {
		return h, errHello
	}
	copy(h.ID[:], p[1:])
	p = p[1+IDSize:]
	h.N, h.Share, h.RTT = binary.BigEndian.Uint32(p), binary.BigEndian.Uint32(p[4:]), time.Duration(binary.BigEndian.Uint16(p[8:]))*time.Millisecond
	if h.N == 0 || h.Share > 1<<24 {
		return h, errHello
	}
	return h, nil
}

// Share is the share of a connection where the network stops one after packets, of which
// making it takes setup: part of the packets, less those.
func Share(packets, setup int, part float64) int {
	return max(int(part*float64(packets))-setup, 0) * Packet
}

// Config is what a Stream goes by.
type Config struct {
	Log *slog.Logger
	// RTT is how long a word takes there and back, as far as is known.
	RTT time.Duration
	// Client: this end makes the connections.
	Client bool
	// Changed, if set, is called when another connection may be needed (Need).
	Changed func()
	// Most, if set, is told how many connections the server says the device may have, 0 for
	// any number, as each is welcomed; and Tight, if set, says whether there is room for so
	// few that one is let go as soon as nothing more is due on it.
	Most  func(n int)
	Tight func() bool
}

// Stats are what a stream did.
type Stats struct {
	// Made is how many connections it went over, and Late how many of them did not
	// bring something in time; Stopped, how many of those the network had stopped.
	Made, Late, Stopped int
	// Again is how many bytes went more than once.
	Again uint64
}

// numbers are those of a stream's connections that there were: each is for one alone.
type numbers struct {
	top uint32
	// had are the last numbersKept up to top, a bit each: the one of n is n's own by its
	// place in it.
	had [numbersKept / 64]uint64
}

// numbersKept: one so far behind the last is taken for one there was. Those that are made at
// the same time are a few apart.
const numbersKept = 1024

// take reports whether there was none of n's yet, and notes that there is.
func (u *numbers) take(n uint32) bool {
	if n > u.top {
		if n-u.top >= numbersKept {
			clear(u.had[:])
		} else {
			for k := u.top + 1; k <= n; k++ {
				u.had[k%numbersKept/64] &^= 1 << (k % 64)
			}
		}
		u.top = n
	} else if u.top-n >= numbersKept || u.had[n%numbersKept/64]&(1<<(n%64)) != 0 {
		return false
	}
	u.had[n%numbersKept/64] |= 1 << (n % 64)
	return true
}

// ErrClosed is what a stream's reads and writes fail with once it is closed.
var ErrClosed = net.ErrClosed

var errPeer = errors.New("short: the far end broke the protocol")

type span struct {
	from, to uint64
	at       time.Time // when it went
	again    bool      // it had gone before
}

type piece struct {
	at uint64
	b  []byte
}

// Stream is one end of the stream.
type Stream struct {
	cfg  Config
	wake chan struct{} // for tend
	done chan struct{} // closed once it is over

	mu   sync.Mutex
	cond *sync.Cond

	// Written and not known to have come in order: out[0] is byte acked. next is the
	// first that has not gone at all; resend, what is to go again, in order.
	out                  []byte
	acked, next, written uint64
	resend               []span

	// Come, in order and not yet read; and ahead of the order.
	in       []byte
	received uint64
	early    []piece
	// untold is since when there is something to acknowledge.
	untold time.Time

	conns []*Conn // the oldest first
	had   numbers
	// reserved are the numbers of connections that are to come (Reserve).
	reserved map[uint32]struct{}
	late     []told
	rtt      time.Duration
	takes    time.Duration // how long a piece lately took to be acknowledged, smoothed
	used     []time.Time   // when connections were used up lately
	busy     time.Time     // when more than a small word last went or came
	heard    time.Time     // when something last came
	// blind is when a connection was last found late with nothing having come since; doubt is
	// that, at the client's end, until something comes on one of those there were (sure).
	blind, doubt time.Time
	stats        Stats

	// closing: Close was called, and what was written goes yet; ended, that it has all come,
	// and the stream is over goodbye later. ends is how many bytes there are in all, once
	// the far end says that there are no more, ending, and peerEnd, that those came, or
	// are waited for no longer.
	closing, ended, closed bool
	ends                   uint64
	ending, peerEnd        bool
	err                    error
	deadlines              [2]time.Time // for reading, and writing
	deadlineTimer          *time.Timer
}

// told is a connection that was late, to be told of until a time: its number, and how
// many of the stream's bytes went on it.
type told struct {
	n     uint32
	put   uint32
	until time.Time
}

// Conn is one of the stream's connections.
type Conn struct {
	s     *Stream
	rw    io.ReadWriteCloser
	meter *wire.Meter
	n     uint32
	share int
	wake  chan struct{}
	done  chan struct{}

	// Under the stream's mu. spent is how much of the share went and came; put and
	// brought, how many of the stream's bytes; queue, what is to be written yet.
	spent        int
	put, brought uint32
	toldPut      uint32 // how many the far end said it put on it, where that was late
	queue        []span
	sayAck       bool
	said         bool // what came was said on it once
	sayClose     bool
	inflight     []span
	lost         []span // what was under way when it was found late
	made         time.Time
	went         time.Time // when something last went or came
	heard        time.Time
	progress     time.Time // when something on it was last known to have come
	back         time.Time // since when what is under way on it has its time anew (goesOn)
	fullAt       time.Time
	lateAt       time.Time // when it was found late
	gone         bool
	cut          bool       // the far end, or the network, ended it
	stopped      bool       // the network had stopped it before all that was put on it came
	count        wire.Count // as it was let go
}

// New returns a stream with no connection yet.
func New(cfg Config) *Stream {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	now := time.Now()
	s := &Stream{cfg: cfg, rtt: cfg.RTT, wake: make(chan struct{}, 1), done: make(chan struct{}), heard: now, busy: now}
	s.cond = sync.NewCond(&s.mu)
	go s.tend()
	return s
}

// Reserve notes that the connection of number n is about to come (Add), whose hello came
// ahead of it, from whoever that is, and may come again: it reports whether that is so for
// the first time, and the stream there still.
func (s *Stream) Reserve(n uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.closing || !s.had.take(n) {
		return false
	}
	if s.reserved == nil {
		s.reserved = map[uint32]struct{}{}
	}
	s.reserved[n] = struct{}{}
	return true
}

// comesLocked reports whether a connection of number n may come: it was reserved, or there
// was none yet. Under mu.
func (s *Stream) comesLocked(n uint32) bool {
	if _, ok := s.reserved[n]; ok {
		delete(s.reserved, n)
		return true
	}
	return s.had.take(n)
}

// Add has the stream go over rw too, a connection whose hello was said, as h says. meter,
// if not nil, counts its packets.
func (s *Stream) Add(rw io.ReadWriteCloser, h Hello, meter *wire.Meter) (*Conn, error) {
	now := time.Now()
	c := &Conn{s: s, rw: rw, meter: meter, n: h.N, share: int(h.Share), wake: make(chan struct{}, 1), done: make(chan struct{}), made: now, went: now, heard: now, progress: now}
	s.mu.Lock()
	if s.closed || s.closing || len(s.conns) >= connsMost || !s.comesLocked(h.N) {
		s.mu.Unlock()
		rw.Close()
		return nil, ErrClosed
	}
	if h.RTT > 0 {
		s.rtt = h.RTT
	}
	at, _ := slices.BinarySearchFunc(s.conns, c.n, func(o *Conn, n uint32) int { return int(int64(o.n) - int64(n)) })
	s.conns = slices.Insert(s.conns, at, c)
	s.stats.Made++
	s.leaveDoubted(now)
	s.deal(now)
	s.mu.Unlock()
	go s.read(c)
	go s.write(c)
	s.look()
	return c, nil
}

// Done is closed once the stream is over.
func (s *Stream) Done() <-chan struct{} { return s.done }

// Heard is when something last came.
func (s *Stream) Heard() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.heard
}

// Stats is what the stream did so far.
func (s *Stream) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// Need is how many connections there are to be with room, making one taking so long, and
// how many there are, but for those in doubt; most is how many more there may be at all.
func (s *Stream) Need(making time.Duration) (want, ready, most int) {
	now, lately := time.Now(), max(usedLately, 2*making)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.used = slices.DeleteFunc(s.used, func(at time.Time) bool { return now.Sub(at) >= lately })
	for _, c := range s.conns {
		if c.usable() && 2*c.room() >= c.share && s.sure(c) {
			ready++
		}
	}
	if s.closing || s.closed {
		return 0, ready, 0
	}
	if want = Ready; now.Sub(s.busy) >= idleAfter {
		want = 1
	}
	return min(want+moreEach*len(s.used), Most), ready, connsMost - len(s.conns)
}

// moves notes that a piece of n bytes goes or came. Under mu.
func (s *Stream) moves(n int, now time.Time) {
	if n < busyFrom {
		return
	}
	idle := now.Sub(s.busy) >= idleAfter
	if s.busy = now; idle {
		s.changed()
	}
}

// Room is how much may go on the connections there are now.
func (s *Stream) Room() (n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		if c.usable() {
			n += c.room()
		}
	}
	return n
}

// Owes is since when an answer is due on c and nothing came on it, zero where none is; and
// spare, that nothing more is to go or come on it. Heard is when something last came.
func (c *Conn) Owes() (since, heard time.Time, spare bool) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	if len(c.inflight) > 0 {
		if since = c.inflight[0].at; c.heard.After(since) {
			since = c.heard
		}
	}
	return since, c.heard, c.gone || len(c.inflight) == 0 && !c.usable()
}

// End ends c: what is under way on it goes again on another.
func (c *Conn) End() { c.s.lose(c) }

// Barren reports whether c ended soon, the far end having let it go before anything of the
// stream's came on it.
func (c *Conn) Barren() bool {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.gone && c.cut && c.brought == 0 && time.Since(c.made) < barrenFor
}

// Done is closed once the stream goes over c no more.
func (c *Conn) Done() <-chan struct{} { return c.done }

// Came is how much of its share went and came, as far as is known.
func (c *Conn) Came() int {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	n := c.spent
	for _, sp := range c.lost {
		n -= counts(8 + int(sp.to-sp.from))
	}
	return max(n, 0)
}

// N is the connection's number.
func (c *Conn) N() uint32 { return c.n }

// Over is how c ended, once it is done: what went and came on it, on the wire, zero where
// that is not known; and whether the network had stopped it before all of its share came
// through.
func (c *Conn) Over() (n wire.Count, stopped bool) {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.count, c.stopped
}

// Lived is how long it lived, until something last came on it.
func (c *Conn) Lived() time.Duration {
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return max(c.heard.Sub(c.made), 0)
}

// underWay is how much of the stream is under way on c. Under the stream's mu.
func (c *Conn) underWay() (n uint64) {
	for _, sp := range c.inflight {
		n += sp.to - sp.from
	}
	return n
}

func (c *Conn) room() int    { return c.share - c.spent }
func (c *Conn) usable() bool { return !c.gone && c.fullAt.IsZero() && c.lateAt.IsZero() }

func (c *Conn) kick() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// spend counts a frame of n bytes against c's share. Under mu.
func (c *Conn) spend(n int, now time.Time) {
	c.spent += counts(n)
	c.went = now
	if c.room() < leastRoom && c.fullAt.IsZero() {
		c.fullAt = now
		c.s.used = append(c.s.used, now)
		c.s.changed()
	}
}

func (s *Stream) changed() {
	if s.cfg.Changed != nil {
		go s.cfg.Changed()
	}
}

// look has tend see to what there is to do.
func (s *Stream) look() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// sure reports whether c is not in doubt. Under mu.
func (s *Stream) sure(c *Conn) bool { return c.heard.After(s.doubt) }

// leaveDoubted has those be used no more that are in doubt still, now that another could be
// made, and on which nothing is under way; the far end is told so. Under mu.
func (s *Stream) leaveDoubted(now time.Time) {
	for _, c := range s.conns {
		if c.usable() && !s.sure(c) && len(c.inflight) == 0 {
			c.fullAt = now
			s.tells(c, now)
		}
	}
}

// deal gives what is to go to the connections with room, the oldest first, and those in
// doubt last. Under mu.
func (s *Stream) deal(now time.Time) {
	if s.dealTo(now, true) {
		s.dealTo(now, false)
	}
}

// dealTo gives what is to go to those that are sure, or that are not, and reports whether
// there is more. Under mu.
func (s *Stream) dealTo(now time.Time, sure bool) bool {
	if s.ending {
		return false
	}
	wary := now.Sub(s.heard) >= s.lateAfter()
	for _, c := range s.conns {
		if s.sure(c) != sure {
			continue
		}
		for c.usable() && !(wary && c.underWay() >= waryMost) {
			room := c.room() - perFrame - frameHead - 8
			sp, ok := s.nextPiece(uint64(min(room, pieceMost)))
			if !ok {
				return false
			}
			sp.at = now
			if len(c.inflight) == 0 {
				c.progress = now
			}
			s.moves(int(sp.to-sp.from), now)
			c.queue, c.inflight = append(c.queue, sp), append(c.inflight, sp)
			c.put += uint32(sp.to - sp.from)
			c.spend(8+int(sp.to-sp.from), now)
			c.kick()
		}
	}
	return true
}

// nextPiece takes the next of what is to go, most bytes at the most: what is to go again
// first. Under mu.
func (s *Stream) nextPiece(most uint64) (sp span, ok bool) {
	if len(s.resend) > 0 {
		r := &s.resend[0]
		sp = span{from: r.from, to: min(r.to, r.from+most), again: true}
		if r.from = sp.to; r.from == r.to {
			s.resend = s.resend[1:]
		}
		s.stats.Again += sp.to - sp.from
		return sp, true
	}
	if s.next < s.written {
		sp = span{from: s.next, to: min(s.written, s.next+most)}
		s.next = sp.to
		s.cond.Broadcast() // there is room for more to be written
		return sp, true
	}
	return sp, false
}

// lateAfter is how long what went may take to be known to have come. Under mu.
func (s *Stream) lateAfter() time.Duration {
	return max(lateLeast, lateTrips*s.rtt+lateMore, min(2*s.takes, lateMost))
}

// soonLate is that of one that is in doubt while there is another to go on: as soon as it
// must have been said to have come. Under mu.
func (s *Stream) soonLate() time.Duration {
	return min(s.lateAfter(), 3*s.rtt/2+2*ackAfter)
}

// closes is when c, which is used up, is let go: by the client's end as clientCloses says, and
// by the server's, which leaves it to that, closesLate later. Under mu.
func (s *Stream) closes(c *Conn) time.Time {
	if s.cfg.Client {
		return s.clientCloses(c)
	}
	return c.fullAt.Add(closesLate)
}

// clientCloses is when the client's end lets c go: closesAfter later, or, where there is room
// for few, as soon as what the far end put on it last must have come. Under mu.
func (s *Stream) clientCloses(c *Conn) time.Time {
	at := c.fullAt.Add(closesAfter)
	if s.tight() {
		if soon := c.went.Add(3*s.rtt/2 + 2*ackAfter); soon.Before(at) {
			return soon
		}
	}
	return at
}

func (s *Stream) tight() bool { return s.cfg.Tight != nil && s.cfg.Tight() }

// write is c's writer.
func (s *Stream) write(c *Conn) {
	var batch []byte
	for {
		s.mu.Lock()
		if c.gone {
			s.mu.Unlock()
			return
		}
		now := time.Now()
		batch = batch[:0]
		// What is said of what came goes ahead of anything: a connection may be stopped
		// before all that is put on it came, and the far end sends the same again and again
		// until it knows. The first on each says it once more, for what was said last may have
		// gone on one that was.
		if c.sayAck || len(c.queue) > 0 && (!s.untold.IsZero() || !c.said && (s.received > 0 || len(s.early) > 0)) {
			batch = s.appendAck(batch, now)
			if n := len(batch); len(c.queue) == 0 {
				c.spend(n-frameHead, now)
			} else {
				batch[0] = frameAckWith
				c.spent += n
			}
			c.sayAck, c.said = false, true
		}
		for _, sp := range c.queue {
			if sp.from = max(sp.from, s.acked); sp.from >= sp.to {
				continue // it came meanwhile, over another
			}
			n := 8 + int(sp.to-sp.from)
			batch = append(batch, frameData, byte(n>>8), byte(n))
			batch = binary.BigEndian.AppendUint64(batch, sp.from)
			batch = append(batch, s.out[sp.from-s.acked:sp.to-s.acked]...)
		}
		c.queue = nil
		if c.sayClose {
			batch = binary.BigEndian.AppendUint64(append(batch, frameClose, 0, 8), s.written)
			c.sayClose = false
		}
		s.mu.Unlock()
		if len(batch) > 0 {
			if _, err := c.rw.Write(batch); err != nil {
				s.lose(c)
				return
			}
			continue
		}
		select {
		case <-c.wake:
		case <-c.done:
			return
		}
	}
}

// appendAck appends an acknowledgement of all that came: 8 bytes, how much came in order;
// one, how many connections of this end's were late, and for each its number and how many
// of the stream's bytes went on it, 4 bytes each; and one, how many ranges came ahead of
// the order, and for each how far ahead it begins, and how long it is, 4 bytes each. Under
// mu.
func (s *Stream) appendAck(b []byte, now time.Time) []byte {
	head := len(b)
	b = append(b, frameAck, 0, 0)
	b = binary.BigEndian.AppendUint64(b, s.received)
	s.late = slices.DeleteFunc(s.late, func(t told) bool { return !now.Before(t.until) })
	late := s.late[max(0, len(s.late)-rangesMost):]
	b = append(b, byte(len(late)))
	for _, t := range late {
		b = binary.BigEndian.AppendUint32(b, t.n)
		b = binary.BigEndian.AppendUint32(b, t.put)
	}
	at := len(b)
	b = append(b, 0)
	var from, to uint64
	ranges := 0
	flush := func() {
		if to > from && ranges < rangesMost {
			b = binary.BigEndian.AppendUint32(b, uint32(from-s.received))
			b = binary.BigEndian.AppendUint32(b, uint32(to-from))
			ranges++
		}
	}
	for _, p := range s.early {
		if p.at > to {
			flush()
			from, to = p.at, p.at
		}
		to = max(to, p.at+uint64(len(p.b)))
	}
	flush()
	b[at] = byte(ranges)
	binary.BigEndian.PutUint16(b[head+1:], uint16(len(b)-head-frameHead))
	s.untold = time.Time{}
	return b
}

// read is c's reader.
func (s *Stream) read(c *Conn) {
	var head [frameHead]byte
	buf := make([]byte, 8+pieceMost) // there are many connections, and none sends more in one
	for {
		if _, err := io.ReadFull(c.rw, head[:]); err != nil {
			s.lose(c)
			return
		}
		n := int(binary.BigEndian.Uint16(head[1:]))
		if n > len(buf) {
			buf = make([]byte, n)
		}
		p := buf[:n]
		if _, err := io.ReadFull(c.rw, p); err != nil {
			s.lose(c)
			return
		}
		now := time.Now()
		s.mu.Lock()
		if after := now.Sub(s.heard); after >= s.lateAfter()/2 {
			s.goesOn(after, now)
		}
		if !s.sure(c) {
			s.doubt = time.Time{} // it was not that those were stopped
		}
		c.heard, s.heard = now, now
		ok := true
		switch head[0] {
		case frameData:
			if ok = len(p) > 8; ok {
				c.brought += uint32(len(p) - 8)
				s.moves(len(p)-8, now)
				ok = s.take(binary.BigEndian.Uint64(p), p[8:], now)
			}
			c.spend(len(p), now)
		case frameAck:
			ok = s.acknowledged(p, now)
			c.spend(len(p), now)
		case frameAckWith:
			ok = s.acknowledged(p, now)
			c.spent += frameHead + len(p)
		case frameWelcome:
			if ok = len(p) > 0; ok && p[0] != WelcomeAdded {
				s.mu.Unlock()
				s.end(errors.New("short: the server does not have the stream any more"))
				return
			}
			if ok && s.cfg.Most != nil {
				most := 0
				if len(p) >= 3 {
					most = int(binary.BigEndian.Uint16(p[1:]))
				}
				go s.cfg.Most(most)
			}
		case frameClose:
			if ok = len(p) == 8; ok && !s.ending {
				s.endsAt(binary.BigEndian.Uint64(p))
			}
		default:
			ok = false
		}
		s.mu.Unlock()
		if !ok {
			s.end(errPeer)
			return
		}
		s.look()
	}
}

// What the server's end answers a hello with, on the connection.
const (
	WelcomeAdded = 0 // the stream goes over it
	WelcomeGone  = 1 // there is no such stream any more
)

// AppendWelcome appends the server's answer to a hello; most is how many connections the
// device may have over the way at once, 0 for any number.
func AppendWelcome(b []byte, status byte, most int) []byte {
	if most == 0 {
		return append(b, frameWelcome, 0, 1, status)
	}
	return binary.BigEndian.AppendUint16(append(b, frameWelcome, 0, 3, status), uint16(min(most, 1<<16-1)))
}

// take puts bytes at their place. Under mu.
func (s *Stream) take(at uint64, b []byte, now time.Time) bool {
	if s.untold.IsZero() {
		s.untold = now
	}
	end := at + uint64(len(b))
	switch {
	case end > s.received+4*window:
		return false
	case end <= s.received:
		return true // it came before: what was said of that did not
	case at > s.received:
		i, _ := slices.BinarySearchFunc(s.early, at, func(p piece, at uint64) int {
			if p.at < at {
				return -1
			}
			return int(min(p.at-at, 1))
		})
		if i < len(s.early) && s.early[i].at == at && len(s.early[i].b) >= len(b) {
			return true
		}
		if len(s.early) >= earlyMost {
			return false
		}
		s.early = slices.Insert(s.early, i, piece{at, slices.Clone(b)})
		return true
	}
	s.in = append(s.in, b[s.received-at:]...)
	s.received = end
	for len(s.early) > 0 && s.early[0].at <= s.received {
		p := s.early[0]
		s.early = s.early[1:]
		if e := p.at + uint64(len(p.b)); e > s.received {
			s.in = append(s.in, p.b[s.received-p.at:]...)
			s.received = e
		}
	}
	if len(s.early) == 0 {
		s.early = nil
	}
	s.peerEnd = s.peerEnd || s.ending && s.received >= s.ends
	s.cond.Broadcast()
	return true
}

// endsAt takes that the far end writes no more, and reads nothing: there are at bytes in
// all, and once they came, or could have, there is no more to read. Nothing goes on any
// more, so that there is room for what is left of them. Under mu.
func (s *Stream) endsAt(at uint64) {
	s.ends, s.ending = at, true
	if s.peerEnd = s.received >= at; !s.peerEnd {
		time.AfterFunc(max(endsWithin, 2*s.rtt+ackAfter), func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.peerEnd = true
			s.cond.Broadcast()
		})
	}
	s.cond.Broadcast()
}

// acknowledged takes what the far end says it has. Under mu.
func (s *Stream) acknowledged(p []byte, now time.Time) bool {
	if len(p) < 10 {
		return false
	}
	has := binary.BigEndian.Uint64(p)
	late, p := int(p[8]), p[9:]
	if has > s.next || len(p) < 8*late+1 {
		return false
	}
	for range late {
		n, put := binary.BigEndian.Uint32(p), binary.BigEndian.Uint32(p[4:])
		p = p[8:]
		for _, c := range s.conns {
			if c.n != n {
				continue
			}
			c.toldPut = put
			switch {
			case !c.lateAt.IsZero():
			case c.brought < put:
				// The far end's bytes did not come on it. Nor would this one's go.
				s.isLate(c, now)
			case c.fullAt.IsZero():
				// They came, and what was said of that did not: the far end uses it no
				// more all the same.
				c.fullAt = now
				s.changed()
			}
		}
	}
	ranges, p := int(p[0]), p[1:]
	if len(p) != 8*ranges {
		return false
	}
	came := make([]span, 0, ranges+1)
	if has > s.acked {
		came = append(came, span{from: s.acked, to: has})
	}
	for range ranges {
		from := has + uint64(binary.BigEndian.Uint32(p))
		came = append(came, span{from: from, to: from + uint64(binary.BigEndian.Uint32(p[4:]))})
		p = p[8:]
	}
	if n := len(came); n > 0 && came[n-1].to > s.next {
		return false
	}
	for _, c := range s.conns {
		s.came(c, came, now)
	}
	s.resend = without(s.resend, came)
	if has > s.acked {
		if s.out = s.out[has-s.acked:]; len(s.out) == 0 {
			s.out = nil
		}
		s.acked = has
		s.cond.Broadcast()
	}
	s.deal(now)
	return true
}

// came takes from what is under way on c what came. Under mu.
func (s *Stream) came(c *Conn, came []span, now time.Time) {
	if len(c.inflight) == 0 {
		return
	}
	left := without(c.inflight, came)
	if len(left) == len(c.inflight) && slices.EqualFunc(left, c.inflight, func(a, b span) bool { return a.from == b.from && a.to == b.to }) {
		return
	}
	if first := c.inflight[0]; !first.again {
		took := max(now.Sub(first.at)-ackAfter, time.Millisecond)
		if s.takes == 0 {
			s.takes = took
		}
		s.takes = (3*s.takes + took) / 4
	}
	c.inflight, c.progress = left, now
}

// without is spans, in order, less what came, in order too.
func without(spans, came []span) []span {
	if len(came) == 0 || len(spans) == 0 {
		return spans
	}
	out := make([]span, 0, len(spans))
	for _, sp := range spans {
		for _, c := range came {
			if c.to <= sp.from {
				continue
			}
			if c.from >= sp.to {
				break
			}
			if c.from > sp.from {
				before := sp
				before.to = c.from
				out = append(out, before)
			}
			sp.from = min(c.to, sp.to)
		}
		if sp.from < sp.to {
			out = append(out, sp)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// isLate has c be used no more, what is under way on it going again on the others. Under
// mu.
func (s *Stream) isLate(c *Conn, now time.Time) {
	c.lateAt, c.lost = now, c.inflight
	s.stats.Late++
	s.tells(c, now)
	s.again(c)
	s.changed()
}

// tells has the far end be told that c is used no more. Under mu.
func (s *Stream) tells(c *Conn, now time.Time) {
	s.late = append(s.late, told{n: c.n, put: c.put, until: now.Add(tellsFor)})
	if s.untold.IsZero() {
		s.untold = now
	}
}

// again has what is under way on c go again on another. Under mu.
func (s *Stream) again(c *Conn) {
	var had []span
	for _, p := range s.conns {
		if p != c {
			had = append(had, p.inflight...) // it goes elsewhere already
		}
	}
	slices.SortFunc(had, func(a, b span) int { return int(int64(a.from) - int64(b.from)) })
	add := without(c.inflight, had)
	c.inflight, c.queue = nil, nil
	if len(add) == 0 {
		return
	}
	all := append(slices.Clone(s.resend), add...)
	slices.SortFunc(all, func(a, b span) int { return int(int64(a.from) - int64(b.from)) })
	merged := all[:1]
	for _, sp := range all[1:] {
		if last := &merged[len(merged)-1]; sp.from <= last.to {
			last.to = max(last.to, sp.to)
		} else {
			merged = append(merged, sp)
		}
	}
	s.resend = merged
	for i := range s.resend {
		s.resend[i].from = max(s.resend[i].from, s.acked)
	}
	s.resend = slices.DeleteFunc(s.resend, func(sp span) bool { return sp.from >= sp.to })
}

// lose takes that c ended: the far end let it go, or the network cut it. What was under
// way on it goes again at once.
func (s *Stream) lose(c *Conn) {
	s.mu.Lock()
	if !c.gone {
		c.cut = true
		s.drop(c)
		s.deal(time.Now())
	}
	s.mu.Unlock()
	s.look()
}

// drop has the stream go over c no more. Under mu.
func (s *Stream) drop(c *Conn) {
	c.gone = true
	c.count, _ = c.meter.Count() // before it is closed
	s.again(c)
	s.conns = slices.DeleteFunc(s.conns, func(o *Conn) bool { return o == c })
	close(c.done)
	go c.rw.Close()
	s.changed()
}

// tend sees to what is due as time passes, until the stream is over: that what came is
// acknowledged, what is late goes again, and the connections that are done are let go.
func (s *Stream) tend() {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	last := time.Now()
	for {
		now := time.Now()
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		if now.Round(0).Sub(last.Round(0))-now.Sub(last) >= slept {
			// The machine slept, and what it had is not what it left.
			for _, c := range slices.Clone(s.conns) {
				s.drop(c)
			}
		}
		last = now
		next := s.due(now)
		s.mu.Unlock()
		timer.Reset(max(next, time.Millisecond))
		select {
		case <-s.wake:
		case <-timer.C:
		case <-s.done:
			return
		}
	}
}

// due does what is due now, and returns in how long the next is. Under mu.
func (s *Stream) due(now time.Time) (next time.Duration) {
	next = time.Minute
	in := func(at time.Time) bool {
		d := at.Sub(now)
		if d > 0 {
			next = min(next, d)
		}
		return d <= 0
	}
	other := slices.ContainsFunc(s.conns, func(c *Conn) bool { return c.usable() && s.sure(c) })
	for _, c := range slices.Clone(s.conns) {
		if len(c.inflight) > 0 && c.lateAt.IsZero() {
			since, after := later(c.inflight[0].at, c.progress), s.soonLate()
			if s.sure(c) || !other {
				since, after = later(since, c.back), s.lateAfter()
			}
			if blind := !s.heard.After(since); in(since.Add(after)) && (!blind || in(s.blind.Add(blindEvery))) {
				if blind {
					if s.blind = now; s.cfg.Client {
						s.doubt = now
					}
				}
				s.isLate(c, now)
			}
		}
		switch {
		case !c.lateAt.IsZero():
			// It was the network that stopped it, and not the line, where others brought
			// something since, and what went on it has not come still.
			if in(c.lateAt.Add(lateFor)) {
				if s.heard.After(c.lateAt) && (c.brought < c.toldPut || c.meter.Owes()) {
					c.stopped = true
					s.stats.Stopped++
				}
				s.drop(c)
			}
		case !c.fullAt.IsZero():
			if in(s.closes(c)) && len(c.inflight) == 0 {
				s.drop(c)
			}
		case s.cfg.Client && c.spent == 0:
			if in(c.made.Add(freshFor)) {
				s.drop(c)
			}
		case !s.cfg.Client:
			if in(c.heard.Add(staleFor)) {
				s.drop(c)
			}
		}
	}
	s.deal(now)
	if !s.untold.IsZero() && in(s.untold.Add(ackAfter)) {
		if c := s.forWords(now); c != nil {
			c.sayAck = true
			c.kick()
		}
		next = min(next, ackAfter) // it may have been that there was none
	}
	if s.closing && !s.ended && (s.acked == s.written || len(s.conns) == 0) {
		s.ended = true
		time.AfterFunc(goodbye, func() { s.end(ErrClosed) })
	}
	return next
}

// goesOn takes that something comes again after a while in which nothing did: the line may
// have stood still, and what is under way on each connection has its time anew. Where that
// was too short for anything to be late, it has it only once: where a small word goes every
// now and then and one of them is lost, there is such a while between any two of what is
// said of the others, and the one that was lost would never be late. Under mu.
func (s *Stream) goesOn(after time.Duration, now time.Time) {
	long := after >= s.lateAfter()
	for _, c := range s.conns {
		if len(c.inflight) > 0 && (long || !c.back.After(later(c.inflight[0].at, c.progress))) {
			c.back = now
		}
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// forWords is the connection that what is said of the stream goes on: the oldest that has
// room, and is not in doubt; else one just used up, which the client's end does not let go
// yet. Under mu.
func (s *Stream) forWords(now time.Time) *Conn {
	for _, sure := range []bool{true, false} {
		for _, c := range s.conns {
			if c.usable() && s.sure(c) == sure {
				return c
			}
		}
	}
	for _, c := range s.conns {
		if c.lateAt.IsZero() && c.room() >= -ackBeyond && now.Sub(c.fullAt) < s.clientCloses(c).Sub(c.fullAt)/2 {
			return c
		}
	}
	return nil
}

// Read reads what came.
func (s *Stream) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.in) == 0 {
		switch {
		case s.peerEnd:
			return 0, io.EOF
		case s.closed || s.closing:
			return 0, s.failure()
		case s.passed(0):
			return 0, os.ErrDeadlineExceeded
		}
		s.cond.Wait()
	}
	n := copy(p, s.in)
	if s.in = s.in[n:]; len(s.in) == 0 {
		s.in = nil
	}
	return n, nil
}

func (s *Stream) failure() error {
	if s.err != nil {
		return s.err
	}
	return ErrClosed
}

// Write writes p, waiting where much waits already for connections that have room.
func (s *Stream) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	written := 0
	for len(p) > 0 {
		for !s.closed && !s.closing && !s.passed(1) && (s.written-s.next >= unsentMost || s.written-s.acked >= window) {
			s.cond.Wait()
		}
		switch {
		case s.closed || s.closing:
			return written, s.failure()
		case s.passed(1):
			return written, os.ErrDeadlineExceeded
		}
		n := min(len(p), unsentMost)
		s.out = append(s.out, p[:n]...)
		s.written += uint64(n)
		written, p = written+n, p[n:]
		s.deal(time.Now())
		s.look()
	}
	return written, nil
}

// passed reports whether the deadline for reading, 0, or writing, 1, passed. Under mu.
func (s *Stream) passed(which int) bool {
	t := s.deadlines[which]
	return !t.IsZero() && !time.Now().Before(t)
}

// SetDeadline is as net.Conn's.
func (s *Stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deadlines = [2]time.Time{t, t}
	if s.deadlineTimer != nil {
		s.deadlineTimer.Stop()
	}
	if !t.IsZero() {
		s.deadlineTimer = time.AfterFunc(time.Until(t), func() { s.mu.Lock(); s.cond.Broadcast(); s.mu.Unlock() })
	}
	s.cond.Broadcast()
	return nil
}

// closeWithin is the longest what was written has to come once the stream is closed, and
// goodbye how long the last word has to go; and endsWithin, how long the far end's last bytes
// are waited for at the least once it said that there are no more.
const (
	closeWithin = 2 * time.Second
	goodbye     = 50 * time.Millisecond
	endsWithin  = 300 * time.Millisecond
)

// Close ends the stream. The far end is told so now, on each connection there is, as the
// network may have stopped any: what it has under way is for nothing, and it goes on over
// another way perhaps. Ours has until the far end has it, or closeWithin.
func (s *Stream) Close() error {
	s.mu.Lock()
	if s.closed || s.closing {
		s.mu.Unlock()
		return nil
	}
	s.closing = true
	for _, c := range s.conns {
		c.sayClose = true
		c.kick()
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	time.AfterFunc(closeWithin, func() { s.end(ErrClosed) })
	s.look()
	return nil
}

// end ends the stream at once.
func (s *Stream) end(err error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed, s.err = true, err
	conns := s.conns
	s.conns = nil
	for _, c := range conns {
		c.gone = true
		close(c.done)
	}
	s.cond.Broadcast()
	s.mu.Unlock()
	close(s.done)
	for _, c := range conns {
		go c.rw.Close()
	}
}
