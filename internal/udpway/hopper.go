// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/deadline"
	"github.com/iprodev/novracore/internal/wire"
)

// Hopper is the client's end of the server's ports: it sends to one of them
// at a time, going on to the next every so often, before the network stops
// the one it is on where it was learned after how much that is, and when it is
// told that nothing comes on it any more (Stopped): from then on each begins as
// a call does, and is kept where that helps (Limits). It takes what comes from
// any of them as from the server. The ports come in an order drawn
// for the connection, each once; after them all another socket is opened, to
// a filter connections that were not seen before, and they come again in
// another order. With one port each move is to another socket.
type Hopper struct {
	ip     netip.Addr
	ports  []uint16
	every  time.Duration // 0: a port is not left by time
	least  time.Duration // for which one is used, unless nothing comes on it
	open   func() (*net.UDPConn, error)
	limits *Limits
	meter  *wire.Meter
	peer   *net.UDPAddr
	// first is what the way sends first of itself to each port (FirstPackets),
	// where nothing was learned; own makes it where that is FirstOwn.
	first string
	own   func() [][]byte
	begin func(port int, again bool) [][]byte
	// usedUp is as HopperConfig has it.
	usedUp func()
	begun  int // flows; under mu

	// on is where packets go now.
	on atomic.Pointer[flow]

	mu    sync.Mutex
	order []uint16 // the ports of this round not yet used
	// moves are when the last ports were left, for how fast they are.
	moves [movesASecond + 1]time.Time
	moved int
	// silent is the port that was said to be stopped last, while it is not
	// known whether the next answers. said counts how often one was, and
	// inARow, those with nothing on any port gone on to since the first.
	silent *silent
	said   int
	inARow atomic.Int32
	// hold, if set, is what it goes by where the port in use is not given up until the next has
	// answered (HopperConfig.Holds).
	hold *holding
	// mutes counts the ports in a row that were lent a call's beginning and
	// were not answered, where the next, which was not, was.
	mutes  int
	socks  []*socket
	closed bool
	// What the sockets were asked to buffer.
	readBuffer, writeBuffer int

	// One socket is read by ReadFrom itself; once there are several (many)
	// each is read by a goroutine of its own, the first too (readFirst), and
	// what they get comes through in.
	many      atomic.Bool
	only      *socket
	readFirst sync.Once
	in        chan []byte
	done      chan struct{}
	deadline  *deadline.Deadline
}

// oldKept is how long a socket that was left is still read, for what was
// under way; and socksMost, how many are read at the most: a program may have no more
// than some hundreds open.
const (
	oldKept   = 3 * time.Second
	socksMost = 128
)

// HopperConfig is what a Hopper goes by.
type HopperConfig struct {
	// Addr is the server's, Ports its ports.
	Addr  netip.Addr
	Ports []uint16
	// Every is how often to go on to another port; 0, never by time alone.
	Every time.Duration
	// Least is how long each is used at the least, whatever was learned, unless
	// nothing comes on it any more: a far end that is asked to follow a connection
	// from one port of this end's to another too often gives it up.
	Least time.Duration
	// Open opens a socket. Where it is connected, it is to the server's one
	// port.
	Open func() (*net.UDPConn, error)
	// First is what is sent to each port before the first packet to it, a
	// port being a flow of its own to a filter, and again after firstAgain of
	// silence (FirstPackets), unless Limits knows better. FirstOwn, which Own makes, goes
	// whatever Limits knows: it was written for the network.
	First string
	Own   func() [][]byte
	// Begin, in the place of First, makes what goes ahead of the first packet to
	// each port, counted from 0, whatever Limits knows; and again, before the next
	// after firstAgain of silence, on which such a port is not left.
	Begin func(port int, again bool) [][]byte
	// Limits is what was learned on the network; nil, nothing.
	Limits *Limits
	// Holds has the port in use not be given up until the next has answered, and two be tried at once
	// after one that is silent (holding); and Two, as from the beginning. They are for a way without
	// Begin.
	Holds, Two bool
	// UsedUp, if set, is called once for each port on which a packet came that was one too
	// many for it to be used on: it is left before the next that goes, and until one does,
	// what comes may be stopped. It does not wait.
	UsedUp func()
	// Meter, if not nil, is told of the ports left and stopped.
	Meter *wire.Meter
}

// socket is one of the client's, and the flows from it.
type socket struct {
	conn      *net.UDPConn
	connected bool
	flows     map[uint16]*flow // under Hopper.mu
	leaves    bool             // nothing goes over it any more (holding.tidyLocked); as flows
}

// flow is what goes between one of the client's sockets and one of the
// server's ports: a connection, to the network.
type flow struct {
	sock   *socket
	port   uint16
	number int // of all of the connection's
	said   int // Hopper.said, when it was gone on to
	// after is why the port before it was left, as far as what goes first on
	// this one hangs on it.
	after left
	// call: it began as a call does; lent, though its way does not of itself.
	// Both are set before its first packet goes. tells, while it did not tell
	// yet whether that helps.
	call, lent bool
	tells      atomic.Bool
	// planned: the one before it was left before it was stopped. ahead is after
	// how many packets it is left where it goes ahead of the others (OneAhead),
	// and 0 for one that does not. Both are under Hopper.mu, but for ahead once
	// it was left, which is under Limits.mu.
	planned bool
	ahead   int
	usedUp  atomic.Bool // HopperConfig.UsedUp was called
	// went is, of one that goes ahead, when each of its packets went: as ahead is.
	went []int64
	// sent is when a packet last went, by the clock on the wall. Under
	// Hopper.mu.
	sent int64
	// Of a Hopper that holds: copies is how many more of the packets go to it too, while it is tried,
	// and answers, that it was the first to answer of those that were; dead, that nothing had come on it
	// as something did on another (Limits.fared); these are under Hopper.mu; and back, when it was gone
	// back to.
	copies        int
	answers, dead bool
	back          atomic.Int64
	// up and down count its packets. passedUp is what up was when the last
	// packet came, at heard; began, when the first went, and answered, when the
	// first came.
	up, down, passedUp     atomic.Int64
	began, answered, heard atomic.Int64
}

// left is why a port was left.
type left int

const (
	leftOtherwise left = iota
	// leftStopped: nothing came on it any more, and it had not begun as a
	// call does.
	leftStopped
	// leftMute: it was lent a call's beginning, and nothing ever came.
	leftMute
)

// callWaits is how long a port that was lent a call's beginning is waited for,
// where nothing has come on it yet.
const callWaits = 2 * time.Second

// passed is how many packets, both ways together, the network let through as
// far as is known: until the last that came.
func (f *flow) passed() int { return int(f.passedUp.Load() + f.down.Load()) }

// surely is passed without the packets that went so shortly before the last came, within as
// long as the first took to be answered, that they may have been stopped, and what came be for
// those before them: of one that goes ahead.
func (f *flow) surely() int {
	answered := f.answered.Load()
	if answered == 0 {
		return int(f.down.Load())
	}
	up, _ := slices.BinarySearch(f.went, f.heard.Load()-(answered-f.began.Load())+1)
	return up + int(f.down.Load())
}

// last is when a packet last came on f, or went first, or first after it was gone back to.
func (f *flow) last() time.Time {
	return time.Unix(0, max(f.heard.Load(), f.began.Load(), f.back.Load()))
}

// slept reports whether the device slept since a packet last came on f: that none comes is for
// that then, and says nothing of the network.
func (f *flow) slept(now time.Time) bool {
	return awake.Through(time.Unix(0, f.began.Load()), f.last(), now) > 0
}

// silent is a port on which nothing came any more, though an answer was due.
type silent struct {
	f       *flow
	next    *flow // the port gone on to
	packets int
	lived   time.Duration
}

// NewHopper opens the first socket.
func NewHopper(c HopperConfig) (*Hopper, error) {
	if len(c.Ports) == 0 {
		return nil, errors.New("udpway: no ports to hop over")
	}
	if (c.First == FirstOwn) != (c.Own != nil) || c.Begin != nil && c.First != "" {
		return nil, errors.New("udpway: packets of its own go first, and what makes them is not given")
	}
	ip := c.Addr.Unmap()
	h := &Hopper{ip: ip, ports: slices.Clone(c.Ports), every: c.Every, least: c.Least, open: c.Open, limits: c.Limits, meter: c.Meter, first: c.First, own: c.Own, begin: c.Begin, usedUp: c.UsedUp,
		peer: net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, c.Ports[0])),
		in:   make(chan []byte, 512), done: make(chan struct{}), deadline: deadline.New()}
	s, err := h.socket()
	if err != nil {
		return nil, err
	}
	h.only, h.socks = s, []*socket{s}
	h.shuffle()
	h.on.Store(h.flowTo(s, h.take()))
	if c.Holds {
		h.hold = &holding{}
		if c.Two {
			if two := h.nextLocked(h.on.Load(), true); two != nil {
				h.hold.tries = []*flow{two}
			}
		}
	}
	return h, nil
}

func (h *Hopper) socket() (*socket, error) {
	conn, err := h.open()
	if err != nil {
		return nil, err
	}
	if h.readBuffer > 0 {
		conn.SetReadBuffer(h.readBuffer)
	}
	if h.writeBuffer > 0 {
		conn.SetWriteBuffer(h.writeBuffer)
	}
	return &socket{conn: conn, connected: conn.RemoteAddr() != nil, flows: map[uint16]*flow{}}, nil
}

// shuffle draws the order the ports come in.
func (h *Hopper) shuffle() {
	h.order = slices.Clone(h.ports)
	rand.Shuffle(len(h.order), func(i, j int) { h.order[i], h.order[j] = h.order[j], h.order[i] })
}

func (h *Hopper) take() uint16 {
	port := h.order[0]
	h.order = h.order[1:]
	return port
}

func (h *Hopper) flowTo(s *socket, port uint16) *flow {
	f := &flow{sock: s, port: port, number: h.begun, said: h.said}
	h.begun++
	s.flows[port] = f
	return f
}

// moveLocked goes on to the next port of the round, or, after the last, to
// the first of another over another socket; stopped, because nothing comes on
// this one any more. Under h.mu.
func (h *Hopper) moveLocked(stopped bool) *flow {
	was := h.on.Load()
	s := was.sock
	if len(h.order) == 0 {
		h.shuffle()
		if fresh, err := h.socket(); err == nil {
			h.replaceLocked(s, fresh)
			s = fresh
		}
	}
	f := h.flowTo(s, h.take())
	f.planned = !stopped
	f.after = was.leftFor(stopped)
	h.on.Store(f)
	h.meter.Moved()
	return f
}

// leftFor is why f is left, as far as what goes first on the next hangs on it.
func (f *flow) leftFor(stopped bool) left {
	switch {
	case f.lent && f.unheard() && !f.slept(time.Now()):
		return leftMute
	case stopped && !f.call:
		return leftStopped
	}
	return leftOtherwise
}

// unheard reports whether nothing ever came on f.
func (f *flow) unheard() bool { return f.heard.Load() == 0 }

// replaceLocked has fresh be read too, and old no more after oldKept. Under
// h.mu.
func (h *Hopper) replaceLocked(old, fresh *socket) {
	h.addLocked(fresh)
	time.AfterFunc(oldKept, func() {
		h.mu.Lock()
		h.socks = slices.DeleteFunc(h.socks, func(s *socket) bool { return s == old })
		h.mu.Unlock()
		old.conn.Close()
	})
}

// addLocked has fresh be read too. Under h.mu.
func (h *Hopper) addLocked(fresh *socket) {
	h.socks = append(h.socks, fresh)
	for len(h.socks) > socksMost {
		h.socks[0].conn.Close()
		h.socks = slices.Delete(h.socks, 0, 1)
	}
	if !h.many.Swap(true) {
		// Whoever reads the first is woken, to read them all.
		h.only.conn.SetReadDeadline(time.Now())
	}
	go h.read(fresh)
}

// due reports whether f is to be left before the next packet; or, where it is for how long one
// is used that it is, within ahead from now.
func (h *Hopper) due(f *flow, now time.Time, ahead time.Duration) bool {
	began := f.began.Load()
	if began == 0 || now.UnixNano()-began < int64(h.least) {
		return false
	}
	calls, every := h.own == nil && h.begin == nil && h.limits.calling() == callsGo, h.every
	switch {
	case calls && !f.call && f.after != leftMute:
		return true // it began before that was known
	case (f.call || h.own != nil) && firstDue(f.sent, now.UnixNano()):
		// A filter has forgotten it, and may have taken what the server sent
		// since for the beginning of something else.
		return true
	case f.lent && f.heard.Load() == 0 && now.UnixNano()-began >= int64(callWaits):
		return true
	case calls && f.call:
		every = 0 // let through as it is, where the next has to be taken for a call again
	}
	if h.spent(f, now, ahead > 0 && !h.leavesAtOnce()) {
		return true
	}
	_, within := h.limits.now()
	if within == 0 || every > 0 && every < within {
		within = every
	}
	return within > 0 && now.UnixNano()-began >= int64(max(within-ahead, within/2))
}

// spent reports whether f had as many packets as one is left after; or, soon, whether it will have by
// the time that another has answered, if they go on as they did.
func (h *Hopper) spent(f *flow, now time.Time, soon bool) bool {
	after, _ := h.limits.now()
	most, had := int64(max(after, f.ahead)), f.up.Load()+f.down.Load()
	if soon && had >= most/2 {
		had += had * int64(h.hold.soonest) / max(now.UnixNano()-f.began.Load(), 1)
	}
	return after > 0 && had >= most
}

// fastLocked notes that a port is left, and reports whether that makes more than movesASecond of
// them within the last second. Under h.mu.
func (h *Hopper) fastLocked(now time.Time) bool {
	h.moves[h.moved%len(h.moves)] = now
	h.moved++
	fast := h.moved >= len(h.moves) && now.Sub(h.moves[h.moved%len(h.moves)]) < time.Second
	if fast {
		h.moved = 0
	}
	return fast
}

// firstLocked is what goes ahead of the packet that goes on f now: where it is
// the first, and where none went for firstAgain. Under h.mu.
func (h *Hopper) firstLocked(f *flow, now time.Time) [][]byte {
	sent, wall := f.sent, now.UnixNano()
	f.sent = wall
	if !firstDue(sent, wall) {
		return nil
	}
	if h.begin != nil {
		again := f.began.Load() != 0
		if !again {
			f.began.Store(wall)
			h.limits.began(f, now)
		}
		return h.begin(f.number, again)
	}
	first := h.limits.first(h.first)
	switch known := h.limits.calling(); {
	case h.own != nil:
		first = FirstOwn
	case f.after == leftMute:
		// Whether the one before was not answered because it began as a call
		// does, one that does not will tell.
		first = h.first
	case f.after == leftStopped && h.limits != nil && known == callsUnknown:
		first = FirstSTUN
	case known == callsUseless:
		h.meter.Called(false)
	}
	if f.began.Load() == 0 {
		f.call = first == FirstSTUN
		f.lent = f.call && h.first != FirstSTUN
		f.tells.Store(f.call)
		f.began.Store(wall)
		h.limits.began(f, now)
	}
	if first == FirstOwn {
		return h.own()
	}
	return FirstPackets(first)
}

func (h *Hopper) WriteTo(p []byte, _ net.Addr) (int, error) {
	now := time.Now()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return 0, net.ErrClosed // and no other socket opened
	}
	f := h.on.Load()
	if h.hold != nil {
		var too *flow
		if f, too = h.goesLocked(len(p), now); too != nil {
			return h.writeBoth(f, too, p, now)
		}
	} else if h.due(f, now, 0) {
		if was := f; was.ahead > 0 {
			defer h.limits.aheadLeft(was, false, now)
			time.AfterFunc(oldKept, func() { h.limits.aheadLeft(was, true, time.Now()) })
		}
		f = h.moveLocked(false)
		h.limits.left(now, h.fastLocked(now))
	}
	first := h.firstLocked(f, now)
	f.up.Add(int64(len(first)) + 1)
	if f.ahead > 0 {
		for range len(first) + 1 {
			f.went = append(f.went, now.UnixNano())
		}
	}
	h.mu.Unlock()
	for _, b := range first {
		h.send(f, b)
	}
	return h.send(f, p)
}

func (h *Hopper) send(f *flow, p []byte) (int, error) {
	if f.sock.connected {
		return f.sock.conn.Write(p)
	}
	return f.sock.conn.WriteToUDPAddrPort(p, netip.AddrPortFrom(h.ip, f.port))
}

// Quiet is since when nothing has come on the port packets go to now: since
// one last came, or since the first went; now where none has.
func (h *Hopper) Quiet() time.Time {
	f := h.on.Load()
	if f.began.Load() == 0 {
		return time.Now()
	}
	return f.last()
}

// InARow is how often Stopped was called with nothing having come since on any
// port gone on to.
func (h *Hopper) InARow() int { return int(h.inARow.Load()) }

// Stopped has the next packet go to another port: nothing comes on this one
// any more, though an answer is due. Whether the network stopped it is known
// once the next answers: where that is silent too the line may be stalling,
// and nothing is learned; nor where something comes on this one after all, or the
// device slept since something did.
func (h *Hopper) Stopped() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.said++
	h.inARow.Add(1)
	f, now := h.on.Load(), time.Now()
	h.silent = nil
	switch heard := f.heard.Load(); {
	case f.slept(now):
	case heard > 0:
		h.silent = &silent{f: f, packets: f.passed(), lived: time.Duration(heard - f.began.Load())}
	case f.planned && f.began.Load() > 0:
		h.limits.strayed(now)
	}
	if h.hold != nil {
		h.stoppedLocked(f, now)
		return
	}
	next := h.moveLocked(true)
	if h.silent != nil {
		h.silent.next = next
	}
}

// isUsedUp reports whether f, on which so many packets were, more than a port is left after, is
// not the one that goes ahead, or used up too.
func (h *Hopper) isUsedUp(f *flow, packets int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return packets >= f.ahead
}

// came notes a packet that came to s from the server's port; false for one
// that did not come from the server.
func (h *Hopper) came(s *socket, from netip.AddrPort) bool {
	if from.Addr().Unmap() != h.ip {
		return false
	}
	f, now := h.on.Load(), time.Now()
	if f.sock != s || f.port != from.Port() {
		h.mu.Lock()
		f = s.flows[from.Port()]
		h.mu.Unlock()
		if f == nil {
			return false
		}
	}
	came := f.down.Add(1)
	up := f.up.Load()
	f.passedUp.Store(up)
	if h.usedUp != nil && !f.usedUp.Load() {
		if after, _ := h.limits.now(); after > 0 && int(came+up) >= after && f == h.on.Load() && h.isUsedUp(f, int(came+up)) && !f.usedUp.Swap(true) {
			h.usedUp()
		}
	}
	if first := f.heard.Swap(now.UnixNano()) == 0; first || f != h.on.Load() {
		if first {
			f.answered.Store(now.UnixNano())
		}
		h.answers(f, first, now)
	}
	if f.tells.Load() {
		if n := h.limits.helps(); n > 0 && f.passed() >= n && f.tells.Swap(false) {
			h.limits.helped()
			if f.lent {
				h.meter.Called(true)
			}
		}
	}
	return true
}

// answers takes that a packet came on f, first, the first of all: whether the
// port that was silent was stopped is known then, and whether those that begin
// as a call does are not answered.
func (h *Hopper) answers(f *flow, first bool, now time.Time) {
	h.mu.Lock()
	if first && h.hold != nil {
		h.heardLocked(f, now)
	}
	if f.said == h.said {
		h.inARow.Store(0)
	}
	switch {
	case f.call:
		h.mutes = 0
	case first && f.after == leftMute && (h.hold == nil || f == h.on.Load()):
		h.mutes++
	}
	mute := h.mutes >= callsFail
	if mute {
		h.mutes = 0
	}
	s := h.silent
	next := s != nil && (f == s.next || h.hold != nil && f.number > s.f.number)
	if s != nil && (f == s.f || next) {
		h.silent = nil
	}
	h.mu.Unlock()
	if mute && h.limits != nil {
		h.limits.unanswered(now)
	}
	if first && f.planned {
		h.limits.followed()
	}
	if !next {
		return
	}
	helps := h.limits.helps()
	if h.limits.stopped(s.f, s.packets, s.lived, now) {
		h.meter.Stopped(s.packets)
		if s.f.lent && s.packets < helps {
			h.meter.Called(false)
		}
	}
}

func (h *Hopper) ReadFrom(p []byte) (int, net.Addr, error) {
	for !h.many.Load() {
		n, from, err := h.only.conn.ReadFromUDPAddrPort(p)
		switch {
		case err == nil:
			if h.came(h.only, from) {
				return n, h.peer, nil
			}
		case !h.many.Load():
			return 0, h.peer, err
		}
	}
	h.readFirst.Do(func() {
		h.only.conn.SetReadDeadline(time.Time{})
		go h.read(h.only)
	})
	select {
	case <-h.deadline.Done():
		return 0, h.peer, os.ErrDeadlineExceeded
	case b := <-h.in:
		n := copy(p, b)
		packets.Put(&b)
		return n, h.peer, nil
	case <-h.done:
		return 0, h.peer, net.ErrClosed
	}
}

// packets are buffers for what is read of several sockets.
var packets = sync.Pool{New: func() any { b := make([]byte, 2048); return &b }}

// read reads s until it is closed.
func (h *Hopper) read(s *socket) {
	for {
		b := (*packets.Get().(*[]byte))[:2048]
		n, from, err := s.conn.ReadFromUDPAddrPort(b)
		switch {
		case errors.Is(err, net.ErrClosed):
			return
		case errors.Is(err, os.ErrDeadlineExceeded):
			// What woke whoever read it alone.
			s.conn.SetReadDeadline(time.Time{})
			continue
		case err != nil:
			// A packet that did not arrive, as the system was told.
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if !h.came(s, from) {
			continue
		}
		select {
		case h.in <- b[:n]:
		case <-h.done:
			return
		}
	}
}

func (h *Hopper) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	close(h.done)
	for _, s := range h.socks {
		s.conn.Close()
	}
	return nil
}

func (h *Hopper) LocalAddr() net.Addr           { return h.on.Load().sock.conn.LocalAddr() }
func (h *Hopper) SetDeadline(t time.Time) error { return h.SetReadDeadline(t) }

// SetWriteDeadline does nothing: a datagram is sent or lost at once.
func (h *Hopper) SetWriteDeadline(time.Time) error { return nil }

func (h *Hopper) SetReadDeadline(t time.Time) error {
	h.deadline.Set(t)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.many.Load() {
		return nil
	}
	return h.only.conn.SetReadDeadline(t)
}

func (h *Hopper) SetReadBuffer(n int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.readBuffer = n
	for _, s := range h.socks {
		s.conn.SetReadBuffer(n)
	}
	return h.on.Load().sock.conn.SetReadBuffer(n)
}

func (h *Hopper) SetWriteBuffer(n int) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.writeBuffer = n
	for _, s := range h.socks {
		s.conn.SetWriteBuffer(n)
	}
	return h.on.Load().sock.conn.SetWriteBuffer(n)
}

// Passed is how many packets passed on the port in use, as far as is known, and for how
// long something came on it.
func (h *Hopper) Passed() (packets int, lived time.Duration) {
	f := h.on.Load()
	if heard := f.heard.Load(); heard > 0 {
		return f.passed(), time.Duration(heard - f.began.Load())
	}
	return 0, 0
}

// Ports is how many of the server's and the device's ports packets went between so
// far.
func (h *Hopper) Ports() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.begun
}

// Peer is the address every packet is reported to come from.
func (h *Hopper) Peer() net.Addr { return h.peer }

// Port returns the port packets are sent to now.
func (h *Hopper) Port() uint16 { return h.on.Load().port }
