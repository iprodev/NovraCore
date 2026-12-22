// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// A session that can move (noise.Ways agreed in the handshake) does not
// run smux over the Noise channel of one way. It runs it over a durable
// connection, which any number of ways carry at once: what one end writes
// reaches the other in order and once, whichever ways carry it, and a way
// that is lost costs, at most, a wait.
//
// Over each way's Noise channel the two ends speak in frames: a type byte,
// a two-byte big-endian length, the payload. The client's first frame on
// a way is a hello: a new session, or the one it names, which this way is
// to carry too, with the bytes of it the client has received in order. The
// server answers with a welcome and the same of its own.
//
// Bytes go with their place in the session, so that any way can carry any
// of them, and the far end puts them in order and drops what it already
// had. They are acknowledged once read, and kept until then, up to a
// window; what a way that is lost or stalled had under way is sent again
// on another. Each end pings each way to learn how long it takes, and a
// way that does not answer while another does is passed over. In standby
// a session's bytes go on its best way, the others kept up by pings and
// taking over at once; split, they go on all its ways.
//
// Where the handshake agreed on noise.Leave, either end may let a way go
// without losing anything it carries: it stops sending the session's bytes
// on it and says LEAVE there, with an ack; the far end does the same and
// answers LEAVE, after which nothing more of the session comes on the way;
// the end that asked then sends its last ack on the way and closes it.
// What either sent on it has then arrived, and is known to have. A client
// renews its ways so: a new connection takes the session up, and the old
// one is let go.
const (
	frameData    = 1 // 8 bytes: where in the session; then its bytes
	frameAck     = 2 // 8 bytes read; 8 bytes received in order
	framePing    = 3 // 8 bytes: a token, to be answered
	framePong    = 4 // the ping's token, then an ack's 16 bytes
	frameClose   = 5 // the session is over
	frameHello   = 6 // the client's first on a way: helloSize bytes
	frameWelcome = 7 // the server's answer: welcomeSize bytes
	frameLeave   = 8 // the way is let go: an ack's 16 bytes (noise.Leave)
	framePad     = 9 // nothing: bytes to be thrown away (noise.Pad)
)

const (
	helloVersion = 2
	helloJoin    = 1 << 0 // carry the session the hello names
	helloSplit   = 1 << 1 // the session's bytes go over all its ways

	helloSize   = 1 + 1 + idSize + 8
	welcomeSize = 1 + 8
	idSize      = 16

	welcomeNew    = 0 // a new session
	welcomeJoined = 1 // the session named, carried by this way too
	welcomeGone   = 2 // the session named is not known (any more)

	dataChunk = 16 << 10
	// writeBatch is the most a way's writer puts in one write.
	writeBatch = 64 << 10
	maxFrame   = 1<<16 - 1
)

// durableConfig sets how a durable connection waits and keeps.
type durableConfig struct {
	// window bounds the bytes written and not yet read by the far end,
	// which each end keeps until they are. It is a bound on memory, not
	// the flow of the session: smux's own window per stream holds a
	// writer back long before, and smux must not be held up in a write,
	// where its writers can give their bytes up while it still reads them
	// (a stream's write deadline).
	window int
	// wayWindow bounds what one way has under way: sent, and not yet
	// known to have arrived.
	wayWindow int
	// An ack is sent once ackStep bytes are read or received, or ackDelay
	// after the first of them.
	ackStep  int
	ackDelay time.Duration
	// pingEvery pings a way after that long without a word on it.
	pingEvery time.Duration
	// stallMin: a way that does not answer a ping in this long, or four
	// times its round trip if longer, is passed over while another way
	// answers.
	stallMin time.Duration
	// deadAfter gives a way up after that long without a word.
	deadAfter time.Duration
	// quietDead gives a way up sooner: once a ping of it has gone
	// unanswered and nothing at all has been heard on it for this long,
	// or eight round trips if longer, while another way of the session
	// answers as it does: that one way is stopped. Where every way is
	// silent together the line may be stalling, and they are given up
	// only after deadAfter: the engine tells which it is by a way of
	// another kind. A way that is slow but carries goes on, since what
	// it carries is heard. 0: never.
	quietDead time.Duration
	// linger ends the session after that long without a way.
	linger time.Duration
	// A way is young for youngFor after it is made: one that does not
	// hold, where a network lets a connection be made and then stops
	// carrying it, is found out in its first seconds. While young it is
	// pinged once youngPing has passed without a word, and given up once
	// a ping is unanswered and nothing has been heard for youngQuiet, or
	// six round trips, or three times as long as the other ways take to
	// answer now, if longer; as quietDead, only while another answers.
	// 0: as any other way.
	youngFor, youngPing, youngQuiet time.Duration
	// pingJitter spreads the time between pings, each by up to this
	// share more or less, so that a way's quiet pings do not come like
	// a clock's ticks. 0: none.
	pingJitter float64
	// firstPing: a way's first ping goes between the two after it is
	// made, at random; at once if zero. The client's goes at once, with
	// its first frames; the server's later, so that the two ends do not
	// ping each other in the first moment, which a web site and its
	// visitor do not.
	firstPing [2]time.Duration
}

// The client gives a way up sooner than the server, which waits longer
// for the client to come back than the client waits for a way.
var (
	clientDurable = durableConfig{
		window: 16 << 20, wayWindow: 4 << 20, ackStep: 64 << 10, ackDelay: 20 * time.Millisecond,
		pingEvery: 10 * time.Second, stallMin: 1500 * time.Millisecond, deadAfter: 25 * time.Second, quietDead: 8 * time.Second, linger: 2 * time.Minute,
		youngFor: YoungFor, youngPing: 2 * time.Second, youngQuiet: 3 * time.Second, pingJitter: 0.4,
	}
	serverDurable = durableConfig{
		window: 16 << 20, wayWindow: 4 << 20, ackStep: 64 << 10, ackDelay: 20 * time.Millisecond,
		pingEvery: 10 * time.Second, stallMin: 1500 * time.Millisecond, deadAfter: 70 * time.Second, linger: 3 * time.Minute, pingJitter: 0.4,
		firstPing: [2]time.Duration{time.Second, 4 * time.Second},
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
	errLeft     = errors.New("session: the way was let go")
)

// YoungFor is how long a way is young after it is made (durableConfig): a
// way lost sooner did not hold.
const YoungFor = transport.YoungFor

// WayLoss is the error a way's loss is told with (wayOptions.onLost): why,
// and how long it lived and what it carried.
type WayLoss struct {
	Err     error
	Lived   time.Duration
	Carried uint64
	// Received is what of it came from the far end.
	Received uint64
	// Silent is how long nothing had come on it; Left, how many ways of
	// the session were left.
	Silent time.Duration
	Left   int
	// Counted: the loss tells of the way, not of the line it went over
	// (transport.WayNews.Counted): it went silent while another way of
	// the session answered as it does, or it was broken.
	Counted bool
}

// attrs are what a log says of the loss: why the way was lost, how long it
// lived, what it carried and how long it had been silent, which tell a
// network that stops ways soon after they are made, or once they carry,
// from one that went away.
func (l *WayLoss) attrs() []any {
	return []any{"why", lossOf(l.Err), "lived", roundTime(l.Lived), "carried", l.Carried, "silent for", roundTime(l.Silent), "ways left", l.Left}
}

func (l *WayLoss) Error() string { return l.Err.Error() }
func (l *WayLoss) Unwrap() error { return l.Err }

// rttOf is how soon w answered of late; 0 while not known, or once it is
// gone.
func (d *durable) rttOf(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w == nil || w.gone {
		return 0
	}
	return w.base()
}

// young reports whether w is young (durableConfig.youngFor).
func (d *durable) young(w *way, now time.Time) bool {
	return d.cfg.youngFor > 0 && now.Sub(w.began) < d.cfg.youngFor
}

// pingAfter is how long w may be silent before it is pinged; 0, never.
func (d *durable) pingAfter(w *way, now time.Time) time.Duration {
	if d.cfg.pingEvery <= 0 {
		return 0
	}
	every := d.cfg.pingEvery
	if d.young(w, now) && d.cfg.youngPing > 0 {
		every = min(d.cfg.youngPing, d.cfg.pingEvery)
	}
	if w.spread > 0 {
		every = time.Duration(float64(every) * w.spread)
	}
	return every
}

// spreadPing picks how much longer or shorter than the interval the next
// ping of w waits. Under d.mu.
func (d *durable) spreadPing(w *way) {
	if j := d.cfg.pingJitter; j > 0 {
		w.spread = 1 - j + 2*j*mrand.Float64()
	}
}

// lossOf says, in a few words, why a way was lost.
func lossOf(err error) string {
	switch {
	case errors.Is(err, errSilent):
		return "it went silent: a ping was not answered and nothing came"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "the other end closed it (or something on the way did)"
	case errors.Is(err, syscall.ECONNRESET):
		return "it was reset (by the server, or something on the way)"
	case errors.Is(err, syscall.ETIMEDOUT):
		return "the network did not carry it any more (timed out)"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "the network went away"
	case err == nil:
		return "it ended"
	}
	return err.Error()
}

// roundTime rounds d for a log: to 100 ms under 10 s, to seconds above.
func roundTime(d time.Duration) time.Duration {
	if d < 10*time.Second {
		return d.Round(100 * time.Millisecond)
	}
	return d.Round(time.Second)
}

// leaveWait is how long an end that asked to let a way go waits for the
// far end's answer before it closes the way all the same, sending again
// on the others what the way had under way.
var leaveWait = 10 * time.Second

// span is the bytes of a session from one place to the next.
type span struct{ from, to uint64 }

// piece is bytes received ahead of the order.
type piece struct {
	at uint64
	b  []byte
}

// durable is the byte stream a session that can move runs over.
type durable struct {
	cfg durableConfig
	log *slog.Logger

	// padLeft is how many writes, on whichever ways write next, are still
	// to be padded since a connection the session carries began its TLS
	// handshake (pad.go).
	padLeft atomic.Int32

	mu   sync.Mutex
	cond *sync.Cond

	split bool // bytes go on all ways, not the best one

	// Written and not yet read by the far end: out[0] is byte acked.
	out     []byte
	acked   uint64
	written uint64
	next    uint64 // the first byte not yet sent on any way
	resend  []span // to send again, in order
	letting int    // bytes streams were let write and have not yet (room.go)
	queue   []*turn
	resent  uint64 // bytes sent again, for what tests see
	peerHas uint64 // received in order by the far end, as it said

	// Received: in order and not yet read, and ahead of the order.
	in       []byte
	received uint64
	early    []piece
	earlyLen int
	consumed uint64
	toldRead uint64
	toldHas  uint64
	since    time.Time // when there was first something to tell

	ways    []*way
	primary *way
	lost    *time.Timer // runs while there is no way
	lostAt  time.Time   // when the last way was lost
	closed  bool
	peerEnd bool
	err     error // what Read and Write fail with once closed
	writing int   // writes under way

	onClosed func()
}

// way is one way's connection carrying a durable connection.
type way struct {
	rw     io.ReadWriteCloser
	wake   chan struct{}
	done   chan struct{}
	read   chan struct{} // closed when its reader stops
	once   sync.Once
	onLost func(error)
	// last is a way over DNS: it answers soon, its queries being small,
	// and carries little, and so it carries the session's bytes only
	// while no other way answers, however soon it answers.
	last bool
	// leaves: the far end lets the way go when asked (noise.Leave).
	leaves bool
	// name and from say which way it is in the log (wayOptions).
	name  string
	from  string
	began time.Time
	// carried counts the bytes of the frames read and written on it;
	// got, of those read: what came from the far end.
	carried atomic.Uint64
	got     atomic.Uint64

	// Under the durable's mu.
	gone        bool
	inflight    []span // sent on this way, not yet known to have arrived
	inflightLen int
	rtt         time.Duration
	// minRTT is the shortest round trip seen within minRTTWindow, at
	// minAt: what the way takes without the bytes queued on it.
	minRTT    time.Duration
	minAt     time.Time
	heard     time.Time
	pingAt    time.Time // when the ping not yet answered went
	pingToken uint64
	lastPing  time.Time
	// spread is how much longer (or shorter) than the interval the next
	// ping waits: 1 for none (pingJitter).
	spread    float64
	firstPing time.Time // not pinged before it (firstPing)
	// pads: the far end takes pad frames (noise.Pad); padFirst is how
	// many of the way's first writes are still to be padded.
	pads     bool
	padFirst int
	progress time.Time // when what it carried last arrived, or it began to carry
	arrived  time.Time // when what it carried last arrived
	stalled  bool
	// pingNow: another way of the session went silent, and this one owed
	// nothing: it is pinged at once, so that its answer, or its silence,
	// tells a way that is stopped from a line that stalls (askOthers).
	pingNow bool
	// askedOthers: the other ways were pinged so since this one went
	// silent; othersSince, since when, this one late, another answered
	// as ways do (answersBesides), zero while none does.
	askedOthers bool
	othersSince time.Time
	pong        bool
	pongToken   uint64
	// Letting it go (frameLeave): leaving, it carries none of the
	// session's bytes; asked, this end began it; sayLeave, LEAVE is to be
	// sent; finish, the far end answered: the last ack goes, and the way
	// is closed.
	leaving  bool
	asked    bool
	sayLeave bool
	finish   bool
}

// base is how long the way takes for a round trip of its own, queues
// left out as far as is known; 0 before it was measured.
func (w *way) base() time.Duration {
	if w.minRTT > 0 {
		return w.minRTT
	}
	return w.rtt
}

// minRTTWindow is how long the shortest round trip of a way stands: a way
// whose path got longer is known by it after this.
const minRTTWindow = 30 * time.Second

// muchSooner reports whether a way of round trip a takes much less time
// than one of b: under half, and by more than ways alike differ by, a busy
// one's queue included, as a way over TLS beside one over DNS does.
func muchSooner(a, b time.Duration) bool {
	return a > 0 && 2*a < b && b-a > 100*time.Millisecond
}

func (w *way) kick() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

func (w *way) end() {
	w.once.Do(func() {
		close(w.done)
		w.rw.Close()
	})
}

// byeWait is how long an ending durable connection waits for its CLOSE to
// be sent and its ways closed by the far end.
const byeWait = 2 * time.Second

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

// Read returns bytes of the session, in order, waiting for them.
func (d *durable) Read(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.in) == 0 {
		switch {
		case d.peerEnd:
			return 0, io.EOF
		case d.closed:
			return 0, d.err
		}
		d.cond.Wait()
	}
	n := copy(p, d.in)
	d.in = d.in[n:]
	if len(d.in) == 0 {
		d.in = nil
	}
	d.consumed += uint64(n)
	d.toTell()
	return n, nil
}

// Write keeps p until the far end has read it, and sends it on the ways
// there are, or the next. It waits while the window is full.
func (d *durable) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.writing++
	defer func() {
		d.writing--
		d.cond.Broadcast()
	}()
	for int(d.written-d.acked) >= d.cfg.window && !d.closed {
		d.cond.Wait()
	}
	if d.closed {
		return 0, d.err
	}
	d.out = append(d.out, p...)
	d.written += uint64(len(p))
	d.kickCarriers()
	return len(p), nil
}

// Close ends the session, telling the far end on every way there is.
func (d *durable) Close() error {
	d.closeWith(io.ErrClosedPipe, true)
	return nil
}

func (d *durable) isClosed() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.closed
}

// hasWay reports whether any way carries the session.
func (d *durable) hasWay() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.ways) > 0
}

// carries reports whether w still carries the session.
func (d *durable) carries(w *way) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return w != nil && !w.gone
}

// waylessFor is how long the session has been without a way: zero while a
// way carries it.
func (d *durable) waylessFor() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ways) > 0 || d.lost == nil {
		return 0
	}
	return time.Since(d.lostAt)
}

// answers reports whether w carries the session and answers its pings.
func (d *durable) answers(w *way) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return w != nil && !w.gone && !w.stalled
}

// hasReceived is how much of the session has come, in order.
func (d *durable) hasReceived() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.received
}

func (d *durable) setSplit(split bool) {
	d.mu.Lock()
	d.split = split
	d.kickCarriers()
	d.mu.Unlock()
}

// closeWith ends the session with err; bye tells the far end, so that it
// does not wait for this end to come back.
func (d *durable) closeWith(err error, bye bool) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed, d.err = true, err
	d.letOn()
	ways := d.ways
	d.ways, d.primary = nil, nil
	for _, w := range ways {
		w.gone = true
	}
	if d.lost != nil {
		d.lost.Stop()
		d.lost = nil
	}
	bye = bye && !d.peerEnd
	onClosed := d.onClosed
	d.cond.Broadcast()
	// The writes under way give up their bytes before this returns: smux,
	// closed after this, may hand them back to their writers as soon as it
	// is, and they would be reused while still read here.
	for d.writing > 0 {
		d.cond.Wait()
	}
	d.mu.Unlock()
	if bye && len(ways) > 0 {
		// CLOSE on every way, and then each kept until the far end, told,
		// closes it: so the CLOSE is read, not lost with a reset.
		var said sync.WaitGroup
		for _, w := range ways {
			said.Add(1)
			go func() {
				defer said.Done()
				if writeFrame(w.rw, frameClose, nil) == nil {
					<-w.read
				}
			}()
		}
		sent := make(chan struct{})
		go func() { said.Wait(); close(sent) }()
		select {
		case <-sent:
		case <-time.After(byeWait):
		}
	}
	for _, w := range ways {
		w.end()
	}
	if onClosed != nil {
		onClosed()
	}
}

// wayOptions says what a way is: onLost, if set, is told when the way is
// lost (not when it is let go, or the session ends); last, that it is a way
// over DNS (way.last); leaves, that the far end lets it go when asked
// (noise.Leave).
type wayOptions struct {
	onLost func(error)
	last   bool
	leaves bool
	pads   bool
	// name and from, for the log: the way in, as "reality:8443", and the
	// client's address; "" where not known.
	name string
	from string
}

// attach is attachWay with the options of a way that cannot be let go.
func (d *durable) attach(rw io.ReadWriteCloser, peerHas uint64, onLost func(error), last bool) (*way, error) {
	return d.attachWay(rw, peerHas, wayOptions{onLost: onLost, last: last})
}

// attachWay adds rw to the ways that carry the session, from what the far
// end says it has received in order.
func (d *durable) attachWay(rw io.ReadWriteCloser, peerHas uint64, o wayOptions) (*way, error) {
	onLost, last := o.onLost, o.last
	d.mu.Lock()
	if d.closed {
		err := d.err
		d.mu.Unlock()
		rw.Close()
		return nil, err
	}
	if peerHas > d.next {
		d.mu.Unlock()
		rw.Close()
		return nil, fmt.Errorf("%w: it has %d bytes, of %d sent", errMismatch, peerHas, d.next)
	}
	// What the far end said it had was counted before it said so on
	// another way that it had read more: it has at least that.
	peerHas = max(peerHas, d.acked)
	now := time.Now()
	w := &way{rw: rw, wake: make(chan struct{}, 1), done: make(chan struct{}), read: make(chan struct{}), onLost: onLost, last: last, leaves: o.leaves, pads: o.pads, name: o.name, from: o.from, began: now, heard: now, progress: now}
	if w.pads && (!w.last || padOverDNS) {
		w.padFirst = padFirst
	}
	// Split between its ways, the session needs each way's round trip
	// from the start, to share its bytes between them by it.
	switch lo, hi := d.cfg.firstPing[0], d.cfg.firstPing[1]; {
	case d.split:
		w.firstPing = now
	case hi > lo:
		w.firstPing = now.Add(lo + time.Duration(mrand.Int64N(int64(hi-lo))))
	default:
		w.firstPing = now.Add(lo)
	}
	if len(d.ways) == 0 && d.next > peerHas {
		// No way carried what was under way: all that the far end has
		// not had goes again.
		d.resend = []span{{peerHas, d.next}}
	}
	d.notePeerHas(peerHas, now)
	if last {
		// A client has one way over DNS, and makes another in its place
		// where the one before carries no more: what that had under way
		// goes again on the new one, now, and not once the old is found
		// silent.
		for _, o := range d.ways {
			if o.last && !o.leaving {
				d.passOver(o)
			}
		}
	}
	d.ways = append(d.ways, w)
	if d.primary == nil || d.primary.last && (!last || d.primary.stalled) {
		// A way that is not over DNS takes the session's bytes from
		// one that is as soon as it comes: it was just made, and so it
		// works. Should it stall, they go back. So does a newer way
		// over DNS from the one before.
		if d.primary != nil && !last {
			d.log.Debug("a way not over DNS carries the session")
		}
		d.primary = w
	}
	if d.lost != nil {
		d.lost.Stop()
		d.lost = nil
	}
	if d.toldRead < d.consumed || d.toldHas < d.received {
		d.since = now.Add(-d.cfg.ackDelay)
	}
	d.letOn()
	d.mu.Unlock()
	go d.readLoop(w)
	go d.writeLoop(w)
	w.kick()
	return w, nil
}

// leave lets w go: it no longer carries the session, and what it had under
// way goes on the others.
func (d *durable) leave(w *way) {
	d.drop(w, errLeft, false, false)
}

// retire lets w go without losing what it carries, where the far end can
// be asked (way.leaves): w carries no more of the session's bytes, and is
// closed once the far end answers, or after leaveWait. Without, it is let
// go at once (leave). The session goes on over its other ways, or waits
// for one.
func (d *durable) retire(w *way) {
	d.mu.Lock()
	if w.gone || d.closed {
		d.mu.Unlock()
		return
	}
	if !w.leaves {
		d.mu.Unlock()
		d.leave(w)
		return
	}
	if w.leaving {
		d.mu.Unlock()
		return
	}
	w.asked, w.sayLeave = true, true
	d.stopCarrying(w)
	d.mu.Unlock()
	w.kick()
	time.AfterFunc(leaveWait, func() {
		d.mu.Lock()
		late := !w.gone
		d.mu.Unlock()
		if late {
			d.log.Debug("the far end did not answer in time; the way is let go all the same")
			d.leave(w)
		}
	})
}

// passOver has the session's other ways carry its bytes, what w had under
// way too, until w answers again. Under mu.
func (d *durable) passOver(w *way) {
	w.stalled = true
	d.addResend(w.inflight)
	w.inflight, w.inflightLen = nil, 0
	if d.primary == w {
		d.primary = d.best()
	}
	d.kickCarriers()
}

// blockedLook is how often a way is looked at while a write to it waits.
const blockedLook = 500 * time.Millisecond

// watchWrite watches w while a write to it waits, from now until the
// function returned is called: its writer, which looks whether the way
// answers, cannot meanwhile. A way that takes no more and on which nothing
// comes is passed over while another answers, and given up after
// deadAfter, as one whose ping goes unanswered.
func (d *durable) watchWrite(w *way) (stop func()) {
	began := time.Now()
	var mu sync.Mutex
	over := false
	var t *time.Timer
	look := func() {
		mu.Lock()
		defer mu.Unlock()
		if over {
			return
		}
		if d.blocked(w, began, time.Now()) {
			over = true
			go d.loseCounted(w, errSilent, false)
			return
		}
		t.Reset(blockedLook)
	}
	mu.Lock()
	t = time.AfterFunc(blockedLook, look)
	mu.Unlock()
	return func() {
		mu.Lock()
		over = true
		t.Stop()
		mu.Unlock()
	}
}

// blocked looks at w, a write to which has waited since began: it passes
// it over where nothing has come on it since while another way answered,
// and reports whether it is to be given up.
func (d *durable) blocked(w *way, began, now time.Time) (dead bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.gone || d.closed {
		return false
	}
	since := began
	if w.heard.After(since) {
		since = w.heard
	}
	if !w.stalled && now.Sub(since) >= d.stallAfter(w) {
		for _, o := range d.ways {
			if o != w && !o.gone && !o.leaving && o.heard.After(since) && o.silentFor(now) < d.stallAfter(o) {
				d.log.Debug("a way takes no more and does not answer; the others carry the session", w.said("rtt", w.rtt)...)
				d.passOver(w)
				break
			}
		}
	}
	return now.Sub(w.heard) >= d.cfg.deadAfter
}

// stopCarrying marks w as being let go: the session's bytes go on the
// other ways from now on. Under mu.
func (d *durable) stopCarrying(w *way) {
	w.leaving = true
	if d.primary == w {
		d.primary = d.best()
	}
	d.kickCarriers()
	if a := d.ackWay(); a != nil && a != w {
		a.kick()
	}
}

// load is what the session has moved, both ways, and what it has written
// that the far end has not yet read.
func (d *durable) load() (moved, backlog uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.received + d.written, d.written - d.acked
}

// wayUse is how long w has carried the session, and the bytes of the
// frames read and written on it.
func (d *durable) wayUse(w *way) (time.Duration, uint64) {
	return time.Since(w.began), w.carried.Load()
}

// lose gives w up as lost; a way being let go is let go.
func (d *durable) lose(w *way, err error) { d.loseCounted(w, err, true) }

// loseCounted gives w up as lost, counted saying whether the loss tells of
// the way (WayLoss.Counted); a way being let go is let go.
func (d *durable) loseCounted(w *way, err error, counted bool) {
	d.mu.Lock()
	leaving := w.leaving
	d.mu.Unlock()
	if leaving {
		d.drop(w, errLeft, false, false)
		return
	}
	d.drop(w, err, true, counted)
}

func (d *durable) drop(w *way, err error, lost, counted bool) {
	d.mu.Lock()
	if w.gone {
		d.mu.Unlock()
		w.end()
		return
	}
	w.gone = true
	quiet := time.Since(w.heard)
	d.ways = slices.DeleteFunc(d.ways, func(o *way) bool { return o == w })
	d.addResend(w.inflight)
	w.inflight, w.inflightLen = nil, 0
	if d.primary == w {
		d.primary = d.best()
	}
	if len(d.ways) == 0 {
		d.waitForWay()
	}
	d.kickCarriers()
	closed := d.closed
	left := len(d.ways)
	d.mu.Unlock()
	w.end()
	if closed {
		return
	}
	if lost {
		// A way that went silent lived until it was last heard.
		lived := time.Since(w.began)
		if errors.Is(err, errSilent) {
			lived = max(lived-quiet, 0)
		}
		loss := &WayLoss{Err: err, Lived: lived, Carried: w.carried.Load(), Received: w.got.Load(), Silent: quiet, Left: left, Counted: counted}
		if w.onLost != nil {
			// Whose way it was says it was lost, as the user reads it.
			go w.onLost(loss)
		} else {
			d.log.Debug("a way was lost", w.said(loss.attrs()...)...)
		}
	} else if errors.Is(err, errLeft) {
		d.log.Debug("a way was let go", w.said("ways left", left)...)
	}
}

// said is what the log says of w: which way it is and whose, where known.
func (w *way) said(attrs ...any) []any {
	if w.name != "" {
		attrs = append(attrs, "way", w.name)
	}
	if w.from != "" {
		attrs = append(attrs, "from", w.from)
	}
	return attrs
}

// best is the way to carry the session's bytes in standby: of those that
// answer, one not over DNS, and of those the quickest. Under mu.
func (d *durable) best() *way {
	var b *way
	for _, w := range d.ways {
		switch {
		case w.leaving:
		case b == nil:
			b = w
		case b.stalled != w.stalled:
			if b.stalled {
				b = w
			}
		case b.last != w.last:
			if b.last {
				b = w
			}
		case w.base() > 0 && (b.base() == 0 || w.base() < b.base()):
			b = w
		}
	}
	return b
}

// reconsider moves the session's bytes off a way over DNS to any other
// that answers; and off any other way to one that takes much less time
// (muchSooner) than it does, one that came, or came back, since it took
// over, but never to a way over DNS. Ways alike stay as they are. Under
// mu.
func (d *durable) reconsider() {
	p := d.primary
	if p == nil {
		return
	}
	if p.last {
		var to *way
		for _, w := range d.ways {
			if w.last || w.stalled || w.gone || w.leaving {
				continue
			}
			if to == nil || w.base() > 0 && (to.base() == 0 || w.base() < to.base()) {
				to = w
			}
		}
		if to != nil {
			d.primary = to
			d.letOn()
			d.log.Debug("a way not over DNS answers again and carries the session", "rtt", to.base())
		}
		return
	}
	if p.base() == 0 {
		return
	}
	var to *way
	for _, w := range d.ways {
		if w == p || w.last || w.stalled || w.gone || w.leaving || !muchSooner(w.base(), p.base()) {
			continue
		}
		if to == nil || w.base() < to.base() {
			to = w
		}
	}
	if to != nil {
		d.primary = to
		d.log.Debug("a way that answers much sooner carries the session", to.said("rtt", to.base(), "before", p.base(), "the way before", p.name)...)
	}
}

// slowBesides reports whether, beside w, another way answers that w should
// give way to: one not over DNS when w is, or one that takes much less time
// than w (muchSooner), a way over DNS never counting against one that is
// not. In split, w is then left out, as its bytes would keep the others'
// waiting. Under mu.
func (d *durable) slowBesides(w *way) bool {
	b := w.base()
	for _, o := range d.ways {
		if o == w || o.stalled || o.gone || o.leaving {
			continue
		}
		switch {
		case w.last && !o.last:
			return true
		case o.last && !w.last:
		case b > 0 && muchSooner(o.base(), b):
			return true
		}
	}
	return false
}

// movesBesideDNS reports whether w, not over DNS, is to be kept though its
// ping is unanswered: only ways over DNS could take over from it, and what
// it carries still arrives, its ping waiting behind it, something having
// arrived since the ping went and lately. Such a way, slow as it is,
// carries more than DNS does. Under mu.
func (d *durable) movesBesideDNS(w *way, now time.Time) bool {
	if w.last || !w.arrived.After(w.pingAt) || now.Sub(w.arrived) >= d.stallAfter(w) {
		return false
	}
	for _, o := range d.ways {
		if o != w && !o.stalled && !o.last && !o.leaving {
			return false
		}
	}
	return true
}

// usable reports whether a way other than w answers. Under mu.
func (d *durable) usableBesides(w *way) bool {
	for _, o := range d.ways {
		if o != w && !o.stalled && !o.leaving {
			return true
		}
	}
	return false
}

// mayCarry reports whether w may carry the session's bytes. Under mu.
func (d *durable) mayCarry(w *way) bool {
	if w.gone || w.leaving {
		return false
	}
	if w.stalled && d.usableBesides(w) {
		return false
	}
	return d.primary == w || d.primary == nil || (d.split && !d.slowBesides(w))
}

// kickCarriers wakes the writers of the ways that may carry bytes. Under
// mu.
func (d *durable) kickCarriers() {
	for _, w := range d.ways {
		if d.mayCarry(w) {
			w.kick()
		}
	}
	d.letOn()
}

// ackWay is the way acks go on: the one carrying the bytes, or else one
// that answers, not over DNS first. Under mu.
func (d *durable) ackWay() *way {
	if d.primary != nil && !d.primary.stalled && !d.primary.leaving {
		return d.primary
	}
	for _, w := range d.ways {
		if !w.stalled && !w.last && !w.leaving {
			return w
		}
	}
	for _, w := range d.ways {
		if !w.stalled && !w.leaving {
			return w
		}
	}
	if d.primary != nil {
		return d.primary
	}
	for _, w := range d.ways {
		if !w.gone {
			return w
		}
	}
	return nil
}

// toTell notes that there is something to acknowledge. Under mu.
func (d *durable) toTell() {
	if d.toldRead == d.consumed && d.toldHas == d.received {
		return
	}
	if d.since.IsZero() {
		d.since = time.Now()
	}
	if w := d.ackWay(); w != nil {
		w.kick()
	}
}

// addResend adds spans to what is to be sent again, above what the far end
// has. Under mu.
func (d *durable) addResend(spans []span) {
	for _, s := range spans {
		if s.to <= d.peerHas {
			continue
		}
		s.from = max(s.from, d.peerHas)
		d.resend = append(d.resend, s)
	}
	if len(d.resend) < 2 {
		return
	}
	sort.Slice(d.resend, func(i, j int) bool { return d.resend[i].from < d.resend[j].from })
	merged := d.resend[:1]
	for _, s := range d.resend[1:] {
		last := &merged[len(merged)-1]
		if s.from <= last.to {
			last.to = max(last.to, s.to)
		} else {
			merged = append(merged, s)
		}
	}
	d.resend = merged
}

// notePeerHas takes what the far end says it has received in order, and
// forgets what is under way below it. Under mu.
func (d *durable) notePeerHas(has uint64, now time.Time) {
	if has <= d.peerHas {
		return
	}
	d.peerHas = has
	d.resend = trimBelow(d.resend, has)
	for _, w := range d.ways {
		before := w.inflightLen
		w.inflight = trimBelow(w.inflight, has)
		w.inflightLen = 0
		for _, s := range w.inflight {
			w.inflightLen += int(s.to - s.from)
		}
		if w.inflightLen != before {
			w.progress, w.arrived = now, now
		}
	}
}

func trimBelow(spans []span, has uint64) []span {
	i := 0
	for i < len(spans) && spans[i].to <= has {
		i++
	}
	spans = spans[i:]
	if len(spans) > 0 && spans[0].from < has {
		spans[0].from = has
	}
	if len(spans) == 0 {
		return nil
	}
	return spans
}

// take puts bytes at their place: in order, ahead of it, or dropped as had.
// Under mu.
func (d *durable) take(at uint64, b []byte) bool {
	end := at + uint64(len(b))
	if end > d.consumed+uint64(2*d.cfg.window+maxFrame) {
		return false // farther ahead than anything may be
	}
	if end <= d.received {
		return true
	}
	if at > d.received {
		i := sort.Search(len(d.early), func(i int) bool { return d.early[i].at >= at })
		if i < len(d.early) && d.early[i].at == at && len(d.early[i].b) >= len(b) {
			return true
		}
		d.early = slices.Insert(d.early, i, piece{at: at, b: slices.Clone(b)})
		d.earlyLen += len(b)
		return true
	}
	d.in = append(d.in, b[d.received-at:]...)
	d.received = end
	for len(d.early) > 0 && d.early[0].at <= d.received {
		p := d.early[0]
		d.early = d.early[1:]
		d.earlyLen -= len(p.b)
		if e := p.at + uint64(len(p.b)); e > d.received {
			d.in = append(d.in, p.b[d.received-p.at:]...)
			d.received = e
		}
	}
	if len(d.early) == 0 {
		d.early = nil
	}
	d.cond.Broadcast()
	d.toTell()
	return true
}

// ackFrom takes what the far end says it read and has. Under mu.
func (d *durable) ackFrom(read, has uint64, now time.Time) bool {
	if has > d.next || read > has {
		return false
	}
	if read > d.acked {
		d.out = d.out[read-d.acked:]
		if len(d.out) == 0 {
			d.out = nil
		}
		d.acked = read
		d.cond.Broadcast()
	}
	d.notePeerHas(has, now)
	d.kickCarriers()
	return true
}

// waitForWay starts the wait for the next way, if it has not started.
// Under mu.
func (d *durable) waitForWay() {
	if d.lost != nil || d.closed {
		return
	}
	d.lostAt = time.Now()
	var t *time.Timer
	t = time.AfterFunc(d.cfg.linger, func() {
		d.mu.Lock()
		mine := d.lost == t && len(d.ways) == 0
		d.mu.Unlock()
		if mine {
			d.closeWith(errLingered, false)
		}
	})
	d.lost = t
}

func (d *durable) readLoop(w *way) {
	defer close(w.read)
	buf := make([]byte, maxFrame)
	for {
		typ, p, err := readFrame(w.rw, buf)
		if err != nil {
			d.lose(w, err)
			return
		}
		w.carried.Add(uint64(3 + len(p)))
		w.got.Add(uint64(3 + len(p)))
		now := time.Now()
		d.mu.Lock()
		// A way that was lost still gives what it had read: its writer
		// may have failed first, as when the far end closed after saying
		// so; what it gives twice is dropped.
		if d.closed {
			// Ended: what still comes is read and dropped until the far
			// end closes too. A connection closed with bytes unread is
			// reset, and a reset can take the CLOSE said on it with it.
			d.mu.Unlock()
			continue
		}
		w.heard = now
		ok := true
		switch typ {
		case frameData:
			ok = len(p) > 8 && d.take(binary.BigEndian.Uint64(p), p[8:])
		case frameAck:
			ok = len(p) == 16 && d.ackFrom(binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), now)
		case framePing:
			if ok = len(p) == 8; ok && !w.gone {
				w.pong, w.pongToken = true, binary.BigEndian.Uint64(p)
				w.kick()
			}
		case framePong:
			if ok = len(p) == 24; !ok {
				break
			}
			if tok := binary.BigEndian.Uint64(p); !w.pingAt.IsZero() && tok == w.pingToken {
				sample := now.Sub(w.pingAt)
				if w.rtt == 0 {
					w.rtt = sample
				} else {
					w.rtt = (7*w.rtt + sample) / 8
				}
				if w.minRTT == 0 || sample < w.minRTT || now.Sub(w.minAt) > minRTTWindow {
					w.minRTT, w.minAt = sample, now
				}
				w.pingAt = time.Time{}
				w.askedOthers = false
				w.progress = now
				if w.stalled {
					w.stalled = false
					d.log.Debug("a way answers again", w.said("rtt", w.rtt)...)
				}
				d.reconsider()
				d.kickCarriers()
			}
			ok = d.ackFrom(binary.BigEndian.Uint64(p[8:]), binary.BigEndian.Uint64(p[16:]), now)
		case frameClose:
			d.peerEnd = true
			d.cond.Broadcast()
		case framePad:
			ok = w.pads
		case frameWelcome:
			// A new session's answer, which comes before its bytes.
			ok = len(p) == welcomeSize && p[0] == welcomeNew
		case frameLeave:
			if ok = w.leaves && len(p) == 16 && d.ackFrom(binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:]), now); !ok || w.gone {
				break
			}
			if w.asked {
				// The far end answered: all it sent on the way is here.
				w.finish = true
			} else {
				// The far end asks: this end stops too, and answers.
				if !w.leaving {
					d.stopCarrying(w)
				}
				w.sayLeave = true
			}
			w.kick()
		default:
			ok = false
		}
		d.mu.Unlock()
		if !ok {
			d.log.Debug("the far end broke the protocol", "frame", typ, "size", len(p))
			d.closeWith(errProtocol, true)
			return
		}
	}
}

// probeAfter is how long w may carry bytes that do not arrive before it is
// pinged; stallAfter, how long the ping may go unanswered before w is
// passed over.
func (d *durable) probeAfter(w *way) time.Duration {
	if w.rtt == 0 {
		return 500 * time.Millisecond
	}
	return max(300*time.Millisecond, 2*w.rtt)
}

func (d *durable) stallAfter(w *way) time.Duration {
	return max(d.cfg.stallMin, 4*w.rtt)
}

// quietAfter is how long w may be silent with a ping unanswered, another
// way answering meanwhile, before it is given up; 0, never. A young way
// waits three times as long as the others take to answer now, if longer:
// on a line that is slow for a while, a way just made is not given up for
// being as slow as the others. Under mu.
func (d *durable) quietAfter(w *way, now time.Time) time.Duration {
	if d.cfg.quietDead <= 0 {
		return 0
	}
	if d.young(w, now) && d.cfg.youngQuiet > 0 {
		return max(min(d.cfg.youngQuiet, d.cfg.quietDead), 6*w.rtt, 3*d.othersTake(w, now))
	}
	return max(d.cfg.quietDead, 8*w.rtt)
}

// silentLook is how often a way that is late, or past its quiet time, is
// looked at again while no other way answers.
const silentLook = 250 * time.Millisecond

// answeredFor is how long, at the least, another way must have answered
// while a way is silent past its quiet time for that one to be given up as
// stopped.
const answeredFor = time.Second

// answeredForDNS is answeredFor where the only ways that answer are over
// DNS and the silent one is not: a line that stalled whole lets their
// queries, asked afresh each second, through at once, while what a TCP
// connection sent waits for the system to send it again, some seconds
// later.
const answeredForDNS = 6 * time.Second

// answeredEnough reports whether another way has answered for long enough
// while w is silent for w to be stopped, not the line stalling. Under mu.
func (d *durable) answeredEnough(w *way, now time.Time) bool {
	if w.othersSince.IsZero() {
		return false
	}
	least := answeredForDNS
	for _, o := range d.ways {
		if d.answersWhile(o, w, now) && (!o.last || w.last) {
			least = answeredFor
		}
	}
	return now.Sub(w.othersSince) >= max(least, 2*w.base())
}

// silentFor is how long w has owed an answer to a ping and had no word:
// 0 while it owes none. Under mu.
func (w *way) silentFor(now time.Time) time.Duration {
	if w.pingAt.IsZero() || w.heard.After(w.pingAt) {
		return 0
	}
	return now.Sub(w.pingAt)
}

// answersBesides reports whether, while w is silent, another way of the
// session answers as ways do: one heard since w's ping went, and not late
// with an answer of its own. Then w is stopped, not the line. Under mu.
func (d *durable) answersBesides(w *way, now time.Time) bool {
	for _, o := range d.ways {
		if d.answersWhile(o, w, now) {
			return true
		}
	}
	return false
}

// answersWhile reports whether o, another way than w, answers as ways do
// while w is silent (answersBesides). Under mu.
func (d *durable) answersWhile(o, w *way, now time.Time) bool {
	if o == w || o.gone || o.leaving || w.pingAt.IsZero() || !o.heard.After(w.pingAt) {
		return false
	}
	return o.silentFor(now) < d.stallAfter(o)
}

// othersTake is how long the ways that answer besides w take to answer
// now: the longest of their round trips, and of how long their pings have
// been under way. Under mu.
func (d *durable) othersTake(w *way, now time.Time) time.Duration {
	var most time.Duration
	for _, o := range d.ways {
		if d.answersWhile(o, w, now) {
			most = max(most, o.rtt, o.silentFor(now))
		}
	}
	return most
}

// askOthers pings at once the session's other ways that owe nothing and
// were not pinged a moment ago, w having gone silent: whether they answer
// tells a way that is stopped from a line that stalls. Under mu.
func (d *durable) askOthers(w *way, now time.Time) {
	for _, o := range d.ways {
		if o == w || o.gone || o.leaving || !o.pingAt.IsZero() || now.Sub(o.lastPing) < d.cfg.stallMin {
			continue
		}
		o.pingNow = true
		o.kick()
	}
}

// silence is how long every way of the session has owed an answer and had
// none (transport.Hearing): 0 while one of them answers or owes nothing,
// or there is none.
func (d *durable) silence() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	least := time.Duration(-1)
	for _, w := range d.ways {
		if w.gone || w.leaving {
			continue
		}
		s := w.silentFor(now)
		if s == 0 {
			return 0
		}
		if least < 0 || s < least {
			least = s
		}
	}
	return max(least, 0)
}

// lastHeard is when a word last came on any of the session's ways; zero
// while it has none.
func (d *durable) lastHeard() time.Time {
	d.mu.Lock()
	defer d.mu.Unlock()
	var last time.Time
	for _, w := range d.ways {
		if !w.gone && w.heard.After(last) {
			last = w.heard
		}
	}
	return last
}

// wayState is how w stands: when it was made and last heard, and how long
// it has owed an answer and had none; ok false once it is gone.
func (d *durable) wayState(w *way) (made, heard time.Time, silent time.Duration, received uint64, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w == nil || w.gone {
		return time.Time{}, time.Time{}, 0, 0, false
	}
	return w.began, w.heard, w.silentFor(time.Now()), w.got.Load(), true
}

// holding reports whether w carries the session and answers: it is not
// gone nor being let go, and not late with an answer.
func (d *durable) holding(w *way) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return w != nil && !w.gone && !w.leaving && w.silentFor(time.Now()) < d.stallAfter(w)
}

func (d *durable) writeLoop(w *way) {
	frame := make([]byte, 0, 3+8+dataChunk+3+24+3+8)
	// What is ready goes in one write, as many frames as there are up to
	// writeBatch bytes: a way below that speaks TLS sends it in records
	// of its own size, as a web server's answer goes, and not a small
	// record for each frame.
	// Over DNS writes are small: what is in one is sent in its order,
	// however soon something smaller comes after it (room.go). And so are
	// the frames, whose bytes are read once the whole frame has come.
	most, chunk := writeBatch, uint64(dataChunk)
	if w.last {
		most, chunk = dataChunk, dnsTurn
	}
	batch := make([]byte, 0, most+cap(frame))
	flush := func() bool {
		if len(batch) == 0 {
			return true
		}
		if w.pads && (w.padFirst > 0 || d.padLeft.Load() > 0) {
			if w.padFirst > 0 {
				w.padFirst--
			} else {
				d.padLeft.Add(-1)
			}
			// Over DNS a filter sees queries of about one size, not
			// the sizes of writes: a pad would hide nothing there, and
			// cost what the way can carry. The write still counts as
			// one of those after a handshake.
			if !w.last || padOverDNS {
				batch = padded(batch)
			}
		}
		stop := d.watchWrite(w)
		_, err := w.rw.Write(batch)
		stop()
		if err != nil {
			d.lose(w, err)
			return false
		}
		w.carried.Add(uint64(len(batch)))
		batch = batch[:0]
		return true
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		for {
			d.mu.Lock()
			if w.gone || d.closed {
				d.mu.Unlock()
				return
			}
			now := time.Now()
			frame = frame[:0]
			if w.finish {
				// The far end has said all it will on the way: the last
				// ack, so that it knows what arrived, then the way is
				// closed.
				frame = append(frame, frameAck, 0, 16)
				frame = binary.BigEndian.AppendUint64(frame, d.consumed)
				frame = binary.BigEndian.AppendUint64(frame, d.received)
				d.toldRead, d.toldHas, d.since = d.consumed, d.received, time.Time{}
				d.mu.Unlock()
				batch = append(batch, frame...)
				if _, err := w.rw.Write(batch); err == nil {
					w.carried.Add(uint64(len(batch)))
				}
				d.drop(w, errLeft, false, false)
				return
			}
			ack := func(typ byte, token uint64) {
				size := 16
				if typ == framePong {
					size = 24
				}
				frame = append(frame, typ, 0, byte(size))
				if typ == framePong {
					frame = binary.BigEndian.AppendUint64(frame, token)
				}
				frame = binary.BigEndian.AppendUint64(frame, d.consumed)
				frame = binary.BigEndian.AppendUint64(frame, d.received)
				d.toldRead, d.toldHas, d.since = d.consumed, d.received, time.Time{}
			}
			if w.sayLeave {
				ack(frameLeave, 0)
				w.sayLeave = false
			}
			if w.pong {
				ack(framePong, w.pongToken)
				w.pong = false
			} else if (d.consumed > d.toldRead || d.received > d.toldHas) && d.ackWay() == w &&
				(d.consumed-d.toldRead >= uint64(d.cfg.ackStep) || d.received-d.toldHas >= uint64(d.cfg.ackStep) || now.Sub(d.since) >= d.cfg.ackDelay) {
				ack(frameAck, 0)
			}
			sent := 0
			// What is to go again goes first, whatever the way has under
			// way: the far end holds what came after it and cannot say it
			// has that until this comes, and so what the way has under
			// way would not get less while this waited (a way let go, or
			// one of two in split, that had bytes before the other's).
			if d.mayCarry(w) {
				var s span
				switch {
				case len(d.resend) > 0:
					s = d.resend[0]
					s.to = min(s.to, s.from+chunk)
					if d.resend[0].from = s.to; d.resend[0].from == d.resend[0].to {
						d.resend = d.resend[1:]
					}
					d.resent += s.to - s.from
				case d.next < d.written && w.inflightLen < d.cfg.wayWindow:
					s = span{d.next, min(d.written, d.next+chunk)}
					d.next = s.to
				}
				if n := int(s.to - s.from); n > 0 {
					frame = append(frame, frameData, byte((8+n)>>8), byte(8+n))
					frame = binary.BigEndian.AppendUint64(frame, s.from)
					frame = append(frame, d.out[s.from-d.acked:s.to-d.acked]...)
					if w.inflightLen == 0 {
						w.progress = now
					}
					w.inflight = append(w.inflight, s)
					w.inflightLen += n
					sent = n
					d.letOn()
				}
			}
			if !w.pingAt.IsZero() {
				w.pingNow = false
			}
			if every := d.pingAfter(w, now); w.pingAt.IsZero() && (w.lastPing.IsZero() && !now.Before(w.firstPing) ||
				(every > 0 && now.Sub(w.heard) >= every && now.Sub(w.lastPing) >= every) ||
				(w.inflightLen > 0 && now.Sub(w.progress) >= d.probeAfter(w)) || w.pingNow) {
				w.pingAt, w.lastPing, w.pingToken, w.pingNow = now, now, uint64(now.UnixNano()), false
				d.spreadPing(w)
				frame = append(frame, framePing, 0, 8)
				frame = binary.BigEndian.AppendUint64(frame, w.pingToken)
			}
			late := !w.pingAt.IsZero() && now.Sub(w.pingAt) >= d.stallAfter(w) && !w.heard.After(w.pingAt)
			if late && !w.askedOthers {
				// Late: are the others? Their answers tell.
				w.askedOthers = true
				d.askOthers(w, now)
			}
			switch {
			case !late || !d.answersBesides(w, now):
				w.othersSince = time.Time{}
			case w.othersSince.IsZero():
				w.othersSince = now
			}
			if !w.pingAt.IsZero() && !w.stalled && now.Sub(w.pingAt) >= d.stallAfter(w) && d.answersBesides(w, now) && !d.movesBesideDNS(w, now) {
				d.passOver(w)
				d.log.Debug("a way does not answer; the others carry the session", w.said("rtt", w.rtt)...)
			}
			// Given up after deadAfter without a word, whatever the others
			// do; sooner only while another has answered as ways do for a
			// moment (answeredFor): this one is stopped, not the line
			// stalling. As a stall ends, every way answers again within a
			// moment of the first, or a few seconds where that is over DNS
			// (answeredForDNS).
			dead, counted := now.Sub(w.heard) >= d.cfg.deadAfter, false
			if q := d.quietAfter(w, now); q > 0 && !w.pingAt.IsZero() && now.Sub(w.pingAt) >= q && now.Sub(w.heard) >= q && d.answeredEnough(w, now) {
				dead, counted = true, true
			}
			d.mu.Unlock()
			if dead {
				d.loseCounted(w, errSilent, counted)
				return
			}
			if len(frame) == 0 {
				break
			}
			batch = append(batch, frame...)
			if sent == 0 {
				break
			}
			if len(batch) >= most && !flush() {
				return
			}
		}
		if !flush() {
			return
		}
		timer.Reset(d.nextWake(w))
		select {
		case <-w.wake:
		case <-timer.C:
		case <-w.done:
			return
		}
	}
}

// nextWake is how long the writer of w may sleep: until an ack is due, a
// ping, a way is to be passed over, or given up.
func (d *durable) nextWake(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	next := d.cfg.deadAfter - now.Sub(w.heard)
	if w.lastPing.IsZero() {
		next = min(next, w.firstPing.Sub(now))
	}
	if every := d.pingAfter(w, now); every > 0 && !w.lastPing.IsZero() {
		next = min(next, every-now.Sub(w.heard), every-now.Sub(w.lastPing))
		if d.young(w, now) {
			// Its youth ends: pings come less often from then on.
			next = min(next, max(d.cfg.youngFor-now.Sub(w.began), time.Millisecond))
		}
	}
	// Once late, or past its quiet time, a silent way is looked at again
	// now and then: whether it is passed over, or given up, turns on
	// whether another answers meanwhile.
	if !w.pingAt.IsZero() && !w.stalled {
		if left := d.stallAfter(w) - now.Sub(w.pingAt); left > 0 {
			next = min(next, left)
		} else {
			next = min(next, silentLook)
		}
	}
	if q := d.quietAfter(w, now); q > 0 && !w.pingAt.IsZero() {
		if left := max(q-now.Sub(w.pingAt), q-now.Sub(w.heard)); left > 0 {
			next = min(next, left)
		} else {
			next = min(next, silentLook)
		}
	}
	if w.inflightLen > 0 && w.pingAt.IsZero() {
		next = min(next, d.probeAfter(w)-now.Sub(w.progress))
	}
	if !d.since.IsZero() && d.ackWay() == w {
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

// hello is the client's first frame on a way.
type hello struct {
	join     bool
	split    bool
	id       [idSize]byte
	received uint64
}

func writeHello(w io.Writer, h hello) error {
	var p [helloSize]byte
	p[0] = helloVersion
	if h.join {
		p[1] |= helloJoin
	}
	if h.split {
		p[1] |= helloSplit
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
	h.join = p[1]&helloJoin != 0
	h.split = p[1]&helloSplit != 0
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
