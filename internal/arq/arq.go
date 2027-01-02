// SPDX-License-Identifier: AGPL-3.0-or-later

// Package arq carries a stream of bytes each way over a link that loses packets and brings
// them in another order, and that can take one only now and then: a way over DNS, on which a
// packet goes with a query, as many a second as the resolvers and the line let through, or
// with the answer to one.
//
// On the wire it is KCP, as the library kcp-go writes it, which Novra had here until core
// v0.110.0: either end may be one of those. When something goes, and goes again, is its own:
//
//   - The link takes a packet at the moment it can carry one (Conn.Next), and it is made then.
//     So nothing waits below the session: no acknowledgement is old as it goes, what is lost
//     goes ahead of what is new, and how long a packet takes is how long the way takes.
//   - Each time that a segment goes has a number of its own, in the field that KCP has the
//     time in, and that comes back with what acknowledges it. So it is known which time it was
//     that came, how long that took, and what went later and came before it.
//   - A segment is lost once two that went later have come, and it has taken longer than they
//     do (trip.late); or, with none that went later, once it has for long (trip.long), which is
//     never more than Longest. It goes again then, as soon as the link takes a packet. That time
//     does not double: what the link takes is what bounds how much is sent.
//   - A packet that goes anyway, with nothing new in it, carries the oldest that is not known
//     to have come.
//   - What was written and has not gone is no more than goes in a moment (ahead): who writes
//     waits, and what is most wanted is chosen as late as can be.
package arq

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/deadline"
)

// KCP's commands, and the size of a segment's header.
const (
	cmdPush = 81 // data
	cmdAck  = 82 // what came
	cmdAsk  = 83 // for how much the far end takes
	cmdTell = 84 // that

	headerLen = 24
)

const (
	// Window is how many segments an end takes past the next one it wants. An older end
	// takes a quarter of that, and says so.
	Window = 1024
	// Longest is how long a segment is waited for at the most before it goes again.
	Longest = 3 * time.Second

	// firstTrip is how long a packet is taken to need, there and back, before one came back;
	// then only, the time doubles with each time that a segment goes.
	firstTrip = 300 * time.Millisecond

	// An acknowledgement goes with the next packet that has room, once it has waited for
	// ackBeside where data goes, or by itself once it has for ackAlone.
	ackBeside = 50 * time.Millisecond
	ackAlone  = 100 * time.Millisecond

	// leastData is the fewest bytes a segment is begun with where there is more to go: in
	// less room than that none is.
	leastData = 32

	// What was written and has not gone is to be gone within ahead, by which the bound on it
	// is narrowed; and it is widened where the link could have taken more. It is between two
	// packets, leastAhead at the least, and mostAhead.
	ahead      = 250 * time.Millisecond
	leastAhead = 512
	firstAhead = 4 << 10
	mostAhead  = 64 << 10

	// How long a packet took is known of those that went within flightsFor, the last
	// flightsMost.
	flightsFor  = 15 * time.Second
	flightsMost = 2 * Window

	// askEvery is how often the far end is asked whether it takes more, once it took none.
	askEvery = time.Second
	// mapMost is the longest map of what came, in bytes: of Window segments.
	mapMost = Window / 8
)

// marked is in the field of an acknowledgement that KCP has a message's piece in, and reads
// with data alone: that whoever wrote it reads a map (Conn.ack).
const marked = 1

var errClosed = net.ErrClosed

// Conn is one end of a connection.
type Conn struct {
	conv          uint32
	mtu           int
	local, remote net.Addr
	// wake is told, with no lock held, that there may be a packet to go; over, that the
	// connection was closed.
	wake, over func()

	readable, writable chan struct{}
	readBy, writeBy    *deadline.Deadline
	done               chan struct{}

	mu     sync.Mutex
	closed bool

	// What goes: the segments from una on, up to next, that were made, and what was written
	// since, by when.
	una, next uint32
	segs      []*segment
	lost      int // of them, that are to go again
	unsent    []byte
	written   []stretch
	bound     int       // on unsent
	bounded   time.Time // when it was last narrowed
	waits     bool      // a writer waits for it
	waited    time.Time // when one last did
	flights   []flight  // the packets with a segment that went lately, by their numbers
	goes      uint32    // the number of the last
	came      [2]flight // the last two to go of those that are known to have come
	trip      trip
	takes     uint32    // how many segments past una the far end takes
	maps      bool      // it reads a map
	due       time.Time // when the next may be lost
	changed   bool      // what came may say that one is
	askAt     time.Time

	// What comes: the segments from want on.
	want   uint32
	early  map[uint32][]byte
	last   uint32 // the furthest of early
	in     [][]byte
	acks   []arrival // what came and was not told of
	ackAt  time.Time // the first of them
	retell int       // how often the last may be told again where there is room to spare
	newest arrival
	tell   bool

	timer   *time.Timer
	timerAt time.Time

	stats Stats
}

// Stats counts what went.
type Stats struct {
	// Segments is how many were made, Again how often one went again as lost, and Spare how
	// often one went where there was room to spare.
	Segments, Again, Spare uint64
	// Trip is how long a packet takes, there and back.
	Trip time.Duration
	// Bound is how much may be written that has not gone.
	Bound int
}

// segment is one that was made, with each time that it went.
type segment struct {
	sn   uint32
	data []byte
	came bool
	lost bool
	went []flight
}

// flight is a packet that went: its number, and when; and that it is known to have come.
type flight struct {
	n    uint32
	at   time.Time
	told bool
}

// arrival is a segment that came, and the number it came with.
type arrival struct{ sn, n uint32 }

// stretch is so much that was written at once.
type stretch struct {
	n  int
	at time.Time
}

// after reports whether a comes after b, of numbers that begin anew at the end.
func after(a, b uint32) bool { return int32(a-b) > 0 }

// trip is how long a packet takes to go and be acknowledged.
type trip struct {
	mid, varies time.Duration
	// lately are the last of them, and sure how long nearly all of those took.
	lately [64]time.Duration
	n      int
	sure   time.Duration
}

func (t *trip) took(d time.Duration) {
	t.lately[t.n%len(t.lately)] = d
	t.n++
	sorted := t.lately
	all := sorted[:min(t.n, len(sorted))]
	slices.Sort(all)
	t.sure = all[len(all)-1-len(all)/16]
	if t.mid == 0 {
		t.mid, t.varies = d, d/2
		return
	}
	t.varies += ((d - t.mid).Abs() - t.varies) / 4
	t.mid += (d - t.mid) / 8
}

// late is how long one takes that is later than nearly all others: a resolver takes twice as
// long as another, and half of what goes through it is not to be taken for lost.
func (t *trip) late() time.Duration { return t.sure + 20*time.Millisecond }

// long is how long is too long for any, the times'th time that it went.
func (t *trip) long(times int) time.Duration {
	if t.mid == 0 {
		return min(firstTrip<<min(times-1, 8), Longest)
	}
	return min(max(t.mid+max(4*t.varies, 100*time.Millisecond), t.late()), Longest)
}

// New returns an end of the connection conv, whose packets are of mtu bytes at the most.
func New(conv uint32, mtu int, local, remote net.Addr) *Conn {
	c := &Conn{
		conv: conv, mtu: mtu, local: local, remote: remote,
		readable: make(chan struct{}, 1), writable: make(chan struct{}, 1),
		readBy: deadline.New(), writeBy: deadline.New(), done: make(chan struct{}),
		takes: 256, early: map[uint32][]byte{},
		goes: 1, bound: max(firstAhead, 2*mtu),
	}
	c.timer = time.AfterFunc(time.Hour, c.look)
	c.timer.Stop()
	return c
}

// Conv is the connection's number.
func (c *Conn) Conv() uint32 { return c.conv }

// WakeWith has wake told whenever there may be a packet to go (Next), from now on.
func (c *Conn) WakeWith(wake func()) {
	c.mu.Lock()
	c.wake = wake
	worth := c.worth(time.Now())
	c.mu.Unlock()
	if worth && wake != nil {
		wake()
	}
}

// OverWith has over told once the connection is closed.
func (c *Conn) OverWith(over func()) {
	c.mu.Lock()
	c.over = over
	closed := c.closed
	c.mu.Unlock()
	if closed && over != nil {
		over()
	}
}

// Stats returns what went so far.
func (c *Conn) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.Trip, s.Bound = c.trip.mid, c.bound
	return s
}

// Ahead is how much may be written that has not gone: about what goes in a moment (ahead).
func (c *Conn) Ahead() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bound
}

// poke puts a token in c, if it has none.
func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// ---------------------------------------------------------------------------
// What goes.

// Write takes p to go, as there is room for it.
func (c *Conn) Write(p []byte) (int, error) {
	n := 0
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return n, errClosed
		}
		now := time.Now()
		if room := min(c.bound-len(c.unsent), len(p)-n); room > 0 {
			c.unsent = append(c.unsent, p[n:n+room]...)
			c.written = append(c.written, stretch{room, now})
			n += room
		}
		if c.waits = n < len(p); c.waits {
			c.waited = now
		}
		wake := c.settle(now)
		c.mu.Unlock()
		wake()
		if n == len(p) {
			return n, nil
		}
		select {
		case <-c.writable:
		case <-c.done:
			return n, errClosed
		case <-c.writeBy.Done():
			c.mu.Lock()
			c.waits = false
			c.mu.Unlock()
			return n, os.ErrDeadlineExceeded
		}
	}
}

// Next is the packet to go now, in a query or an answer with room for so many bytes of it, or
// nil: what was lost, then what is new, and what acknowledges. Anyway is that the query, or the
// answer, goes whatever there is to say: then what need not go yet does, and, with nothing else,
// what may have been lost.
func (c *Conn) Next(room int, anyway bool) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room = min(room, c.mtu); c.closed || room < headerLen {
		return nil
	}
	now := time.Now()
	c.judge(now)
	again := c.again(room)
	fresh := again == nil && c.mayMake() && room-headerLen >= min(leastData, len(c.unsent), c.mtu-headerLen)
	var p []byte
	switch waits := now.Sub(c.ackAt); {
	case len(c.acks) > 0 && (again != nil || fresh) && waits >= ackBeside,
		len(c.acks) > 0 && again == nil && !fresh && (anyway || waits >= ackAlone):
		p = c.ack(room, again != nil || fresh)
	case again != nil:
		c.stats.Again++
		p = c.goesNow(again, now)
	case fresh:
		p = c.goesNow(c.make(room-headerLen, now), now)
	case c.tell:
		c.tell = false
		p = c.header(cmdTell, 0, 0, 0)
	case !c.askAt.IsZero() && !now.Before(c.askAt):
		c.askAt = now.Add(askEvery)
		p = c.header(cmdAsk, 0, 0, 0)
	case anyway && c.retell > 0:
		if c.retell--; c.maps {
			p = c.ack(room, false)
		} else {
			// An older end takes the time since what it is acknowledged for how long a
			// packet takes, each time that it is, and waits for that before it sends one again.
			p = c.header(cmdTell, 0, 0, 0)
		}
	case anyway:
		if s := c.oldest(room, now); s != nil {
			c.stats.Spare++
			p = c.goesNow(s, now)
		}
	}
	c.arm(now)
	return p
}

// Waits reports whether there is a packet that is to go now.
func (c *Conn) Waits() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.judge(now)
	return c.worth(now)
}

// header is that of a packet of cmd.
func (c *Conn) header(cmd, piece byte, sn, n uint32) []byte {
	b := make([]byte, headerLen, c.mtu)
	binary.LittleEndian.PutUint32(b, c.conv)
	b[4], b[5] = cmd, piece
	binary.LittleEndian.PutUint16(b[6:], uint16(max(Window-len(c.in), 0)))
	binary.LittleEndian.PutUint32(b[8:], n)
	binary.LittleEndian.PutUint32(b[12:], sn)
	binary.LittleEndian.PutUint32(b[16:], c.want)
	return b
}

// mayMake reports whether there is something new to go, and the far end takes it.
func (c *Conn) mayMake() bool {
	return len(c.unsent) > 0 && c.next-c.una < min(c.takes, Window)
}

// make makes a segment of the next bytes that were written, room at the most.
func (c *Conn) make(room int, now time.Time) *segment {
	n := min(room, len(c.unsent))
	s := &segment{sn: c.next, data: append(make([]byte, 0, n), c.unsent[:n]...)}
	c.segs, c.next = append(c.segs, s), c.next+1
	c.stats.Segments++
	// How long the first of them waited says whether too much does.
	if wait := now.Sub(c.written[0].at); wait > ahead && now.Sub(c.bounded) > ahead {
		c.bound, c.bounded = max(int(float64(c.bound)*ahead.Seconds()/wait.Seconds()), leastAhead, 2*c.mtu), now
	}
	for left := n; left > 0; {
		if first := &c.written[0]; first.n > left {
			first.n -= left
			break
		}
		left -= c.written[0].n
		c.written = c.written[1:]
	}
	if c.unsent = c.unsent[n:]; len(c.unsent) == 0 {
		c.unsent, c.written = nil, nil
		if n < room && (c.waits || !c.waited.IsZero() && now.Sub(c.waited) < ahead) {
			// More was to be written, and there was room for it.
			c.bound = min(2*c.bound, mostAhead)
		}
	}
	if free := c.bound - len(c.unsent); free >= max(c.bound/4, 1) {
		poke(c.writable)
	}
	return s
}

// goesNow is the packet that s goes in now.
func (c *Conn) goesNow(s *segment, now time.Time) []byte {
	if s.lost {
		s.lost = false
		c.lost--
	}
	c.goes++
	f := flight{n: c.goes, at: now}
	s.went = append(s.went, f)
	for len(c.flights) > 0 && (len(c.flights) >= flightsMost || now.Sub(c.flights[0].at) > flightsFor) {
		c.flights = c.flights[1:]
	}
	c.flights = append(c.flights, f)
	if at := now.Add(c.trip.long(len(s.went))); c.due.IsZero() || at.Before(c.due) {
		c.due = at
	}
	b := c.header(cmdPush, 0, s.sn, c.goes)
	binary.LittleEndian.PutUint32(b[20:], uint32(len(s.data)))
	return append(b, s.data...)
}

// again is the first segment of those lost that fits room.
func (c *Conn) again(room int) *segment {
	if c.lost == 0 {
		return nil
	}
	for _, s := range c.segs {
		if s.lost && headerLen+len(s.data) <= room {
			return s
		}
	}
	return nil
}

// oldest is the first segment not known to have come, for a packet with room to spare, if it
// is not as good as certain to be on its way still.
func (c *Conn) oldest(room int, now time.Time) *segment {
	least := max(c.trip.mid/2, ackAlone)
	for _, s := range c.segs {
		if !s.came && headerLen+len(s.data) <= room && now.Sub(s.went[len(s.went)-1].at) >= least {
			return s
		}
	}
	return nil
}

// judge finds out which segments are lost, by now, and when the next may be.
func (c *Conn) judge(now time.Time) {
	if !c.changed && (c.due.IsZero() || now.Before(c.due)) {
		return
	}
	c.changed, c.due = false, time.Time{}
	for _, s := range c.segs {
		if s.came || s.lost {
			continue
		}
		last := s.went[len(s.went)-1]
		wait := c.trip.long(len(s.went))
		if !c.came[1].at.IsZero() && after(c.came[1].n, last.n) {
			wait = min(wait, c.trip.late())
		}
		if at := last.at.Add(wait); !now.Before(at) {
			s.lost = true
			c.lost++
		} else if c.due.IsZero() || at.Before(c.due) {
			c.due = at
		}
	}
}

// has notes that s came; f is the packet that it came in, where that is known.
func (c *Conn) has(s *segment, f flight) {
	if !s.came {
		if s.came = true; s.lost {
			s.lost = false
			c.lost--
		}
		s.data = nil
	}
	switch {
	case f.at.IsZero():
	case c.came[0].at.IsZero() || after(f.n, c.came[0].n):
		c.came[0], c.came[1] = f, c.came[0]
	case f.n != c.came[0].n && (c.came[1].at.IsZero() || after(f.n, c.came[1].n)):
		c.came[1] = f
	}
}

// upTo notes that all segments before sn came.
func (c *Conn) upTo(sn uint32, now time.Time) {
	if !after(sn, c.una) || after(sn, c.next) {
		return
	}
	n := int(sn - c.una)
	for _, s := range c.segs[:n] {
		if !s.came {
			c.has(s, c.told(s.only(), now))
		}
	}
	clear(c.segs[:n])
	if c.segs, c.una = c.segs[n:], sn; len(c.segs) == 0 {
		c.segs = nil
	}
}

// only is the number of the packet that s went in, if it was one; 0 if not.
func (s *segment) only() uint32 {
	if len(s.went) == 1 {
		return s.went[0].n
	}
	return 0
}

// told is the packet n, which is known to have come, and by which it is known how long one
// takes: each of them, whether or not its segment came sooner in another, or those that take
// longest would never be known.
func (c *Conn) told(n uint32, now time.Time) flight {
	if len(c.flights) == 0 {
		return flight{}
	}
	i := n - c.flights[0].n
	if i >= uint32(len(c.flights)) {
		return flight{}
	}
	if f := &c.flights[i]; !f.told {
		f.told = true
		c.trip.took(now.Sub(f.at))
	}
	return c.flights[i]
}

// at is the segment sn, if it was made and not all before it are known to have come.
func (c *Conn) at(sn uint32) *segment {
	if i := sn - c.una; i < uint32(len(c.segs)) {
		return c.segs[i]
	}
	return nil
}

// ---------------------------------------------------------------------------
// What comes.

// Input takes p, a packet from the far end. It reports false for one of another connection.
func (c *Conn) Input(p []byte) bool {
	if len(p) < headerLen || binary.LittleEndian.Uint32(p) != c.conv {
		return false
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return true
	}
	now := time.Now()
	for len(p) >= headerLen && binary.LittleEndian.Uint32(p) == c.conv {
		cmd, piece := p[4], p[5]
		takes, n := uint32(binary.LittleEndian.Uint16(p[6:])), binary.LittleEndian.Uint32(p[8:])
		sn, una := binary.LittleEndian.Uint32(p[12:]), binary.LittleEndian.Uint32(p[16:])
		size := binary.LittleEndian.Uint32(p[20:])
		if p = p[headerLen:]; uint64(size) > uint64(len(p)) || cmd < cmdPush || cmd > cmdTell {
			break
		}
		body := p[:size]
		p = p[size:]
		if !after(c.una, una) {
			if c.takes = takes; takes > 0 {
				c.askAt = time.Time{}
			} else if c.askAt.IsZero() {
				c.askAt = now.Add(askEvery)
			}
		}
		switch cmd {
		case cmdAck:
			c.maps = c.maps || piece == marked
			f := c.told(n, now)
			if s := c.at(sn); s != nil {
				c.has(s, f)
			}
			for i, b := range body {
				for bit := range 8 {
					if b&(1<<bit) != 0 {
						if s := c.at(una + 1 + uint32(8*i+bit)); s != nil && !s.came {
							c.has(s, c.told(s.only(), now))
						}
					}
				}
			}
		case cmdPush:
			c.takesIn(sn, n, body, now)
		case cmdAsk:
			c.tell = true
		}
		c.upTo(una, now)
	}
	c.changed = true
	wake := c.settle(now)
	c.mu.Unlock()
	wake()
	return true
}

// takesIn takes the segment sn, which came with the number n.
func (c *Conn) takesIn(sn, n uint32, body []byte, now time.Time) {
	if !after(c.want+Window, sn) || len(c.in) >= Window {
		return // there is no room for it: it is as if it was lost
	}
	if c.newest = (arrival{sn, n}); len(c.acks) == 0 {
		c.ackAt = now
	}
	c.acks, c.retell = append(c.acks, c.newest), 2
	if _, had := c.early[sn]; had || after(c.want, sn) {
		return
	}
	body = append([]byte(nil), body...)
	if sn != c.want {
		if len(c.early) == 0 || after(sn, c.last) {
			c.last = sn
		}
		c.early[sn] = body
		return
	}
	for ok := true; ok; body, ok = c.early[c.want] {
		delete(c.early, c.want)
		c.in = append(c.in, body)
		c.want++
	}
	poke(c.readable)
}

// ack is a packet of room bytes at the most that says what came: that all before want did,
// one with the number it came with, and, to an end that reads it, which of those after want
// did, a bit for each. To another, those one after another, each with a header of its own. Beside
// is that data goes too, which is to have room as well.
func (c *Conn) ack(room int, beside bool) []byte {
	if c.maps || len(c.early) == 0 {
		b := c.header(cmdAck, marked, c.newest.sn, c.newest.n)
		if len(c.early) > 0 {
			n := min(int(c.last-c.want+7)/8, mapMost, room-headerLen)
			binary.LittleEndian.PutUint32(b[20:], uint32(n))
			b = append(b, make([]byte, n)...)
			for i := range uint32(8 * n) {
				if _, ok := c.early[c.want+1+i]; ok {
					b[headerLen+i/8] |= 1 << (i % 8)
				}
			}
		}
		c.acks = c.acks[:0]
		return b
	}
	if beside {
		room = max(room/2, headerLen)
	}
	var b []byte
	left := c.acks[:0]
	for i, a := range c.acks {
		switch {
		case len(b)+headerLen > room:
			left = append(left, a)
		case after(c.want, a.sn) && i < len(c.acks)-1:
			// What says that all before want came says so of this one.
		default:
			b = append(b, c.header(cmdAck, marked, a.sn, a.n)...)
		}
	}
	if c.acks = left; b == nil {
		b = c.header(cmdAck, marked, c.newest.sn, c.newest.n)
	}
	return b
}

// Read reads what came.
func (c *Conn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		c.mu.Lock()
		if len(c.in) > 0 {
			n, full := 0, len(c.in) >= Window
			for n < len(p) && len(c.in) > 0 {
				k := copy(p[n:], c.in[0])
				n += k
				if c.in[0] = c.in[0][k:]; len(c.in[0]) == 0 {
					c.in[0] = nil
					c.in = c.in[1:]
				}
			}
			if len(c.in) == 0 {
				c.in = nil
			} else {
				poke(c.readable)
			}
			wake := func() {}
			if full && len(c.in) < Window {
				c.tell = true // that there is room again
				wake = c.settle(time.Now())
			}
			c.mu.Unlock()
			wake()
			return n, nil
		}
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return 0, io.EOF
		}
		select {
		case <-c.readable:
		case <-c.done:
		case <-c.readBy.Done():
			return 0, os.ErrDeadlineExceeded
		}
	}
}

// ---------------------------------------------------------------------------

// worth reports whether there is something to go now.
func (c *Conn) worth(now time.Time) bool {
	return !c.closed && (c.lost > 0 || c.mayMake() || c.tell || len(c.acks) > 0 && now.Sub(c.ackAt) >= ackAlone ||
		!c.askAt.IsZero() && !now.Before(c.askAt))
}

// settle sees to what is due after a change, and returns what is to be called once the lock is
// given back.
func (c *Conn) settle(now time.Time) func() {
	c.judge(now)
	c.arm(now)
	if c.wake != nil && c.worth(now) {
		return c.wake
	}
	return func() {}
}

// arm has the connection looked at again when the next thing is due.
func (c *Conn) arm(now time.Time) {
	at := c.due
	sooner := func(t time.Time) {
		if at.IsZero() || t.Before(at) {
			at = t
		}
	}
	if len(c.acks) > 0 && now.Sub(c.ackAt) < ackAlone {
		sooner(c.ackAt.Add(ackAlone))
	}
	if !c.askAt.IsZero() && now.Before(c.askAt) {
		sooner(c.askAt)
	}
	if c.closed || at.Equal(c.timerAt) {
		return
	}
	if c.timerAt = at; at.IsZero() {
		c.timer.Stop()
		return
	}
	c.timer.Reset(max(at.Sub(now), 0))
}

// look is the timer's.
func (c *Conn) look() {
	c.mu.Lock()
	c.timerAt = time.Time{}
	wake := c.settle(time.Now())
	c.mu.Unlock()
	wake()
}

// Close ends this end of the connection; what has not gone is dropped, and the far end is not
// told.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	c.timer.Stop()
	c.segs, c.unsent, c.written, c.flights, c.lost = nil, nil, nil, nil, 0
	over := c.over
	close(c.done)
	c.mu.Unlock()
	if over != nil {
		over()
	}
	return nil
}

// LocalAddr and RemoteAddr are those that New was given.
func (c *Conn) LocalAddr() net.Addr  { return c.local }
func (c *Conn) RemoteAddr() net.Addr { return c.remote }

func (c *Conn) SetDeadline(t time.Time) error {
	c.readBy.Set(t)
	c.writeBy.Set(t)
	return nil
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.readBy.Set(t)
	return nil
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.writeBy.Set(t)
	return nil
}

var _ net.Conn = (*Conn)(nil)

// ErrPacket is returned for a packet that begins no connection.
var ErrPacket = errors.New("arq: no packet that begins a connection")

// Begins returns the number of the connection that p begins: one of its first segments, as
// another than the first may come before it.
func Begins(p []byte) (conv uint32, err error) {
	if len(p) < headerLen || p[4] != cmdPush || binary.LittleEndian.Uint32(p[12:]) >= beginsWithin {
		return 0, ErrPacket
	}
	return binary.LittleEndian.Uint32(p), nil
}

// beginsWithin is how many of a connection's segments may begin it.
const beginsWithin = 8
