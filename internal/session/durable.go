// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"cmp"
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

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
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
//
// Some networks let the first packets of each connection through and then
// stop carrying it, without a word. The client finds such a way out by what
// was asked on it and got no answer (chokeAfter), makes another connection
// beside it, and says in its hello that it comes in place of the one the
// session was on; and it has a way it has just made filled by the server
// (FILL), to see that more than the first packets come through (noise.Fill).
// A way that can go on over another of its server's ports (QUIC's) does that
// first, with all that is under way on it, before another connection is made
// (portsInARow).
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
	// frameFill asks the far end to send so many bytes (four bytes, big
	// endian) of pad frames on the way it comes on, once nothing else is to
	// go (noise.Fill).
	frameFill = 10
	// frameShort is the first on a connection that is one of the many a way is made of
	// (noise.Short): which way's, its number and its share (short.Hello).
	frameShort = 11
)

const (
	helloVersion = 2
	helloJoin    = 1 << 0 // carry the session the hello names
	helloSplit   = 1 << 1 // the session's bytes go over all its ways
	helloInstead = 1 << 2 // with helloJoin: in place of the way that carried them, which stopped (noise.Fill)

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
	// fillMost is how much a way is filled in all, however often it is
	// asked: none of it is counted as the user's. (A server that takes no short
	// connections fills one with transport.ProofMost.)
	fillMost = 1 << 20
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
	// known to have arrived. queued, if set, bounds it sooner, by how quick
	// the way is: to about what it carries in that time (pace.go). What goes in
	// waits then for waits at the least for what went before, or this end would
	// have nothing to send when the way takes more; yields has it wait no longer
	// where the far end sends much as well, whose word of that waits meanwhile.
	wayWindow     int
	queued, waits time.Duration
	yields        bool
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
	// deadAfter gives a way up after that long without a word; and dnsDead one over DNS, if
	// that is longer. There are lines on which now and then no resolver answers for ten seconds
	// to thirty, and then all do as before (Iran, January 2027); and another way over DNS, which
	// would go over the same resolvers, would have all to say again that the one before had not
	// heard of.
	deadAfter, dnsDead time.Duration
	// quietDead gives a way up sooner: once a ping of it has gone
	// unanswered and nothing at all has been heard on it for this long,
	// or eight round trips if longer, while another way of the session
	// answers as it does: that one way is stopped. Where every way is
	// silent together the line may be stalling, and they are given up
	// only after deadAfter: the engine tells which it is by a way of
	// another kind. A way that is slow but carries goes on, since what
	// it carries is heard. 0: never.
	quietDead time.Duration
	// soonPing pings a way on which the session's bytes went, either way,
	// and nothing has come for this long since, or for two round trips if
	// longer: once after each such burst. What was asked may have been
	// answered, and the answer not let through: only this end can tell.
	// chokeAfter is how long nothing comes, from when an answer was due,
	// before the way is taken for choked (wayOptions.onChoke), or four
	// round trips if longer. 0: neither.
	soonPing, chokeAfter time.Duration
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
	// follows: this end's bytes go where the far end's come once nothing was heard for so
	// long on the way they went on, nor of what went on it (follow); and rather on a way that
	// was heard of so much later than another. The far end makes the ways, and lets them go:
	// but where the network stops each connection after a second or two, this end is not told
	// of each, and what it has to say went on one after another of those. 0: neither.
	follows time.Duration
	// sleeps: this end's machine may sleep, a phone or a laptop, and what is silent then
	// was not stopped by the network (slept).
	sleeps bool
}

// The client gives a way up sooner than the server, which waits longer
// for the client to come back than the client waits for a way.
var (
	clientDurable = durableConfig{
		window: 16 << 20, wayWindow: 4 << 20, queued: 900 * time.Millisecond, waits: 150 * time.Millisecond, yields: true, ackStep: 64 << 10, ackDelay: 20 * time.Millisecond,
		pingEvery: 10 * time.Second, stallMin: 1500 * time.Millisecond, deadAfter: 25 * time.Second, dnsDead: 45 * time.Second, quietDead: 8 * time.Second, linger: 2 * time.Minute,
		youngFor: YoungFor, youngPing: 2 * time.Second, youngQuiet: 3 * time.Second, pingJitter: 0.4,
		soonPing: 800 * time.Millisecond, chokeAfter: 2500 * time.Millisecond, sleeps: true,
	}
	serverDurable = durableConfig{
		window: 16 << 20, wayWindow: 4 << 20, queued: time.Second, waits: 500 * time.Millisecond, ackStep: 64 << 10, ackDelay: 20 * time.Millisecond,
		pingEvery: 10 * time.Second, stallMin: 1500 * time.Millisecond, deadAfter: 70 * time.Second, linger: 3 * time.Minute, pingJitter: 0.4,
		firstPing: [2]time.Duration{time.Second, 4 * time.Second}, follows: time.Second,
	}
)

// A way that can go on over another of its server's ports (ports) leaves the
// one it is on once a ping on it is not answered and no packet at all comes on
// it for portSilent, or four round trips if longer, and asks again on the
// next at once: portsInARow of them, one after another, and for no longer than
// portsWithin in all. Only then is it taken for silent as any other way is,
// and another connection made. It is pinged soonPingPorts, not soonPing, after
// the session's bytes went on it; and once more halfway through its silence
// where a packet came after the ping: the far end may have much to send again
// before its answer, and be waiting to, as after a port was stopped, and
// acknowledges the second at once where the port is open.
const (
	portSilent    = 700 * time.Millisecond
	portsInARow   = 3
	portsWithin   = 5 * time.Second
	soonPingPorts = 500 * time.Millisecond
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
	errLapsed   = errors.New("session: the machine slept, and the far end gave the way up meanwhile")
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
	// Count is what went and came on the way, on the wire; zero where that
	// is not known.
	Count wire.Count
	// Told: the way was told of as one that held. Made is when it was made.
	Told bool
	Made time.Time
	// Idle and Short are transport.WayNews'.
	Idle  time.Duration
	Short *transport.ShortWay
	// Slept is for how long the machine slept since the way was last heard of: it is lost for
	// that, and not counted.
	Slept time.Duration
	// sent is what the log says of what this end sent on it (sends).
	sent []any
}

// sends is a connection that can say, for the log at its way's end, what this end sent on
// it: over QUIC, whose packets are ours to send, and whose losses the system does not know.
type sends interface{ sent() []any }

// takesOn is how much goes on rw in a moment, if it says so (arq.Conn).
func takesOn(rw any) func() int {
	if c, ok := rw.(interface{ Ahead() int }); ok {
		return c.Ahead
	}
	return nil
}

// sentOn is what rw says so of itself, as the way's option; nil where it says nothing.
func sentOn(rw any) func() []any {
	if s, ok := rw.(sends); ok {
		return s.sent
	}
	return nil
}

// attrs are what a log says of the loss: why the way was lost, how long it
// lived, what it carried and how long it had been silent, which tell a
// network that stops ways soon after they are made, or once they carry,
// from one that went away.
func (l *WayLoss) attrs() []any {
	attrs := []any{"why", lossOf(l.Err), "lived", roundTime(l.Lived), "carried", l.Carried, "silent for", roundTime(l.Silent), "ways left", l.Left}
	if l.Slept > 0 {
		attrs = append(attrs, "the device slept", roundTime(l.Slept))
	}
	return append(append(attrs, shortAttrs(l.Short)...), l.sent...)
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
	if w.short {
		every = shortPings
	}
	if !w.stalled && !w.settled() {
		// Whether it goes on answering is to be known.
		every = min(every, settleFirst/2)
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
	case errors.Is(err, errLapsed):
		return "the device slept, and the server gave it up meanwhile"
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

	// Written and not yet read by the far end: the first of out is byte acked.
	out     held
	acked   uint64
	written uint64
	next    uint64 // the first byte not yet sent on any way
	resend  []span // to send again, in order
	letting int    // bytes streams were let write and have not yet (room.go)
	queue   []*turn
	turns   uint64 // how much each stream that writes on and on was let write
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

	// epoch is what this end's clock is said from (clock), cameAt when received last
	// grew. far is how far the far end's was when it last said it, and lag, by how much
	// what came there then was before that was known here, by the two clocks.
	epoch, cameAt time.Time
	far           int64
	lag           time.Duration
	// known is what is known of each way in, by its name.
	known map[string]known
	// tally is what the log is told of what the session carries (minute.go).
	tally tally
}

// tick is what a time is said in (frameAck).
const tick = 100 * time.Microsecond

// clock is t as this end says it.
func (d *durable) clock(t time.Time) uint32 { return uint32(t.Sub(d.epoch) / tick) }

// farTime is when something came to the far end, which says so now on w at the end of p, or
// does not: about then. It can be told from other such times; how far that clock is from
// this end's is not known. Under mu.
func (d *durable) farTime(w *way, p []byte, now time.Time) time.Time {
	if !w.times {
		return now.Add(-d.lag)
	}
	d.far += int64(int32(binary.BigEndian.Uint32(p[len(p)-4:]) - uint32(d.far)))
	at := d.epoch.Add(time.Duration(d.far) * tick)
	d.lag = now.Sub(at)
	return at
}

// way is one way's connection carrying a durable connection.
type way struct {
	rw     io.ReadWriteCloser
	wake   chan struct{}
	done   chan struct{}
	read   chan struct{} // closed when its reader stops
	closed chan struct{} // once rw is (end)
	once   sync.Once
	onLost func(error)
	// told: its stage said that it held (transport.WayNews.Told).
	told atomic.Bool
	// limited is the way as what was learned of how much one carries knows it
	// (wayOptions.limits); usage, how much it has. reached says, once, that it carried
	// mark bytes, where that is set, or that something of the session's went on it,
	// where tellUse is (tell).
	limits  *limits.Limits
	limited *limits.Conn
	usage   func() limits.Carried
	mark    atomic.Uint64
	tellUse bool // under the durable's mu
	reached chan struct{}
	// onChoke is wayOptions'; chokeSaid, that it was called and nothing has
	// come on the way since. dataAt is when a frame of the session's bytes
	// last went on the way, either way; owedAt, since when the answer to the
	// ping under way is due: the ping's time, or that of what it was sent
	// after.
	onChoke        func(*way)
	chokeSaid      bool
	dataAt, owedAt time.Time
	// lapsed is for how long the machine slept where the connection is no more for that, and
	// another is being made in its place (overslept); 0 where not.
	lapsed time.Duration
	// ports is wayOptions'; movedAt, when it last went on over another for
	// nothing having come on the one it was on.
	ports    ports
	ownPorts bool
	movedAt  time.Time
	shown    string // wayOptions'
	// short, bundle and onMost are wayOptions'.
	short  bool
	bundle *bundle
	onMost func(int)
	// last is a way over DNS: it answers soon, its queries being small,
	// and carries little, and so it carries the session's bytes only
	// while no other way answers, however soon it answers.
	last bool
	// leaves: the far end lets the way go when asked (noise.Leave).
	leaves bool
	// times: the far end says when what it acknowledges came (noise.Times); pingedAt, when
	// the ping to be answered did.
	times    bool
	pingedAt time.Time
	// name and from say which way it is in the log (wayOptions).
	name      string
	from      string
	sent      func() []any
	inAMoment func() int // how much goes on it in that, if it is known (wayOptions.takes)
	began     time.Time
	// begun is wayOptions'; began, where that is not known.
	begun time.Time
	// carried counts the bytes of the frames read and written on it;
	// got, of those read: what came from the far end.
	carried atomic.Uint64
	got     atomic.Uint64

	// Under the durable's mu.
	gone        bool
	inflight    []sent // sent on this way, not yet acknowledged
	inflightLen int
	// flow is how quickly what is sent on it arrives, and how much of it is
	// under way; put, how much was sent on it in all, and pingPut, how much
	// before the ping not yet answered (pace.go). come, up to which place put on
	// it all came; and acked, how much of what was on it the far end said it has
	// (taken). askedCame, how much was taken when the first ping not answered went.
	flow                    flow
	put, pingPut, askedCame uint64
	come, acked             uint64
	// laid is what is under way on it, whether the session has it elsewhere or not;
	// pingGiven, how the flow stood when the ping went.
	laid      []laid
	pingGiven given
	// news is wayOptions'. movedOn is when its connection was last seen to
	// carry while nothing was said over it, looked being how much it had by
	// lookedAt, counted since lookedFor, the last word (look).
	news                         func() time.Time
	movedOn, lookedAt, lookedFor time.Time
	looked                       uint64
	// freeRTT is rtt, but of pings alone that went with next to nothing under
	// way before them (ownRTT); pingFree says the one under way is such.
	freeRTT  time.Duration
	pingFree bool
	rtt      time.Duration
	// made is wayOptions': what a ping of it is waited for by until one was answered (trip).
	made time.Duration
	// place is the way in whose place it was made (tookPlace).
	place *way
	// minRTT is the shortest round trip seen within minRTTWindow, at
	// minAt: what the way takes without the bytes queued on it.
	minRTT    time.Duration
	minAt     time.Time
	heard     time.Time
	pingAt    time.Time // when the ping not yet answered went
	askedAt   time.Time // when the first went of those not answered: pingAt, but for one asked again on another port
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
	// fills, meter: wayOptions'. ask is what is still to be asked for, of
	// askedFor in all; fillLeft, how much of what the far end asked
	// for is still to go, and filled, how much went or is to.
	fills    bool
	meter    *wire.Meter
	ask      uint32
	askedFor uint64
	fillLeft int
	filled   int
	// proving: the way is being tried by what it is filled with, and takes the session from
	// no way over DNS that answers until it is known to carry (proved): it may be stopped
	// a moment later. At the server's end (mayAsk) it is not known at first whether it is
	// one, and that it carries is that the client's bytes, or its acks, come on it.
	proving, mayAsk bool
	// wakes counts how often its writer woke, for what tests see.
	wakes    atomic.Uint64
	progress time.Time // when what it carried last arrived, or it began to carry
	arrived  time.Time // when what it carried last arrived
	stalled  bool
	// stalls is how often in a row it was passed over, each time before it
	// had answered for stallForgotten; upSince, when it answered again last;
	// sample, its last round trip.
	stalls  int
	upSince time.Time
	sample  time.Duration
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

// madeMost is the most that is taken of how long a way's making took: its end may have had
// something else to wait for.
const madeMost = 3 * time.Second

// trip is how long a word takes on w there and back: as its pings have it, or, where none
// was answered yet, as its making had. 0 where neither is known.
func (w *way) trip() time.Duration { return cmp.Or(w.rtt, w.made) }

// base is how long the way takes for a round trip of its own, queues
// left out as far as is known; 0 before it was measured.
func (w *way) base() time.Duration {
	if w.minRTT > 0 {
		return w.minRTT
	}
	return w.rtt
}

// free is how long w takes there and back with nothing waiting on it that either end put
// there, as far as is known (flow.path); 0 before it was measured. A way that carries much
// has about a second of it waiting all the while, and none that is idle does.
func (w *way) free() time.Duration {
	if p := w.flow.path; p > 0 && p < w.base() {
		return p
	}
	return w.base()
}

// How long a way that was passed over must have answered again before the
// session's bytes go back to it from one that carries them: settleFirst, and
// twice as long for each time more in a row, to stallForgotten; answering
// for that long, it is as good as new. A way that stops for a few seconds
// again and again answers soon in between, and would take the bytes back
// each time only to hold them up.
const (
	settleFirst    = 5 * time.Second
	stallForgotten = time.Minute
)

// settled reports whether the way, if it was passed over, has answered for
// long enough since. Off a way over DNS, which carries little, one that
// stopped once is taken back at once (reconsider).
func (w *way) settled() bool {
	return w.stalls == 0 || !w.stalled && w.heard.Sub(w.upSince) >= min(settleFirst<<min(w.stalls-1, 4), stallForgotten)
}

// takes is how long the way takes for a round trip now: what it takes to
// carry the bytes of another. Its shortest of late (base) is what it took
// before it slowed down.
func (w *way) takes() time.Duration {
	return max(w.rtt, w.sample)
}

// heardLately is how lately a way must have said a word for the session to be
// moved to it.
const heardLately = time.Second

// answersNow reports whether w said a word just now. One that did not is asked,
// unless it was, and looked at again once it answers. Under durable.mu.
func (w *way) answersNow(now time.Time) bool {
	if now.Sub(w.heard) < heardLately {
		return true
	}
	if w.pingAt.IsZero() && !w.pingNow {
		w.pingNow = true
		w.kick()
	}
	return false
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

// carries counts n bytes of the frames that go and come on w.
func (w *way) carries(n int) {
	now := w.carried.Add(uint64(n))
	if m := w.mark.Load(); m > 0 && now >= m && w.mark.CompareAndSwap(m, 0) {
		w.reach()
	}
}

func (w *way) reach() {
	select {
	case w.reached <- struct{}{}:
	default:
	}
}

// used notes that something of the session's went on w at now, either way. Under mu.
func (w *way) used(now time.Time) {
	w.dataAt = now
	if w.tellUse {
		w.tellUse = false
		w.reach()
	}
}

// tell has w.reached told once w has carried so many bytes, 0 for not by that, or now, if
// it has; and, where use, once something of the session's goes on it, or now, if that did
// after since.
func (d *durable) tell(w *way, bytes uint64, use bool, since time.Time) {
	w.mark.Store(bytes)
	w.carries(0)
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.tellUse = use; use && w.dataAt.After(since) {
		w.used(w.dataAt)
	}
}

// idleBefore is for how long nothing had gone or come on w when the first went that was
// not answered; 0 where nothing is due on it. Under mu.
func (w *way) idleBefore() time.Duration {
	if w.askedAt.IsZero() {
		return 0
	}
	return max(w.owedAt.Sub(w.lastWord()), 0)
}

// idleBefore is way.idleBefore.
func (d *durable) idleBefore(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return w.idleBefore()
}

// owed reports whether an answer is owed on w: something of the session's went on it that
// the far end is not known to have, or it was asked, with nothing heard since, some round
// trips ago; or, where w is stale, so old that it may have been stopped while it was idle,
// ever.
func (d *durable) owed(w *way, stale bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	if w.silentFor(now) >= d.probeAfter(w) {
		return true
	}
	since, last := w.progress, w.lastWord()
	if stale && !last.After(since) {
		return w.inflightLen > 0
	}
	if last.After(since) {
		since = last
	}
	return w.inflightLen > 0 && now.Sub(since) >= d.probeAfter(w)
}

func (w *way) kick() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// end ends w, and has what it runs over closed beside: that may take a while
// where a write is stuck on it, which nobody is to wait for.
func (w *way) end() {
	w.once.Do(func() {
		if w.limited != nil {
			w.limited.End(w.usage())
		}
		close(w.done)
		go func() {
			w.rw.Close()
			close(w.closed)
		}()
	})
}

// byeWait is how long an ending durable connection waits for its CLOSE to
// be sent and its ways closed by the far end; and byeSoon, how long for one of
// them that does not take the CLOSE by then, or anything at all: it takes no
// more. endWait is how long its ways may take to be closed then.
const (
	byeWait = 2 * time.Second
	byeSoon = 400 * time.Millisecond
	endWait = 400 * time.Millisecond
)

// bye says CLOSE on w, and returns once the far end, told, closed it: so the
// CLOSE is read, not lost with a reset.
func (w *way) bye() {
	var said atomic.Bool
	over := make(chan struct{})
	go func() {
		defer close(over)
		if writeFrame(w.rw, frameClose, nil) == nil {
			said.Store(true)
			<-w.read
		}
	}()
	taken := func() uint64 { return w.meter.Taken() + w.got.Load() }
	before, soon, most := taken(), time.NewTimer(byeSoon), time.NewTimer(byeWait)
	defer soon.Stop()
	defer most.Stop()
	for {
		select {
		case <-over:
			return
		case <-most.C:
			return
		case <-soon.C:
			if !said.Load() || taken() == before {
				return
			}
		}
	}
}

func newDurable(cfg durableConfig, log *slog.Logger) *durable {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	d := &durable{cfg: cfg, log: log, epoch: time.Now()}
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
func (d *durable) Write(p []byte) (int, error) { return d.WriteBuffers([][]byte{p}) }

// WriteBuffers is Write for what is in pieces (pieces).
func (d *durable) WriteBuffers(v [][]byte) (int, error) {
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
	n := 0
	for _, p := range v {
		d.out.add(p)
		n += len(p)
	}
	d.written += uint64(n)
	d.kickCarriers()
	return n, nil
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
	if d.tally.timer != nil {
		d.tally.timer.Stop()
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
	var ending sync.WaitGroup
	for _, w := range ways {
		ending.Go(func() {
			if bye {
				w.bye()
			}
			if w.sent != nil {
				d.log.Debug("a way ended with its session", w.said(append([]any{"lived", roundTime(time.Since(w.began)), "carried", w.carried.Load()}, w.sent()...)...)...)
			}
			w.end()
			select {
			case <-w.closed:
			case <-time.After(endWait):
			}
		})
	}
	ending.Wait()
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
	// onChoke, if set, is called each time the way goes silent while an
	// answer is due on it (durableConfig.chokeAfter).
	onChoke func(*way)
	last    bool
	leaves  bool
	pads    bool
	times   bool
	// fills: the ends agreed on noise.Fill. ask is how many bytes the way
	// is to be filled with, asked with its first frames (Proof); instead,
	// that it comes in place of the one that carried the session.
	fills   bool
	ask     uint32
	instead bool
	// mayAsk, at the server's end: the client may ask for it to be filled with its first
	// frames.
	mayAsk bool
	// meter counts the packets of the way's connections.
	meter *wire.Meter
	// news, if set, is when what carries the way last had an answer from the
	// server that says nothing of the session: one to a request that took some
	// of its bytes.
	news func() time.Time
	// ports, if set, is what goes on over another of the server's ports; or, ownPorts, of
	// the device's: such a one is mostly not answered where the network stopped the one
	// before, and another connection is, so that it is made at the same time (nextPort).
	ports    ports
	ownPorts bool
	// shown is the name a decoy showed on it (transport.Shows).
	shown string
	// limits, if not nil, is what was learned of how much a connection like the way's
	// carries before the network stops it.
	limits *limits.Limits
	// onMost, if not nil, is told how many connections the server lets the device have
	// over the way, 0 for any number, as a new session begins on it.
	onMost func(int)
	// short: the way is made of many short connections, bundle being the client's end of
	// them; rtt, how long a word takes on it there and back, where that is known.
	short  bool
	bundle *bundle
	rtt    time.Duration
	// quic, at the server's end: it is over QUIC (flow.loose).
	quic bool
	// made is how long a word took there and back as the way was made, 0 where that is not
	// known. A way on a line that is slow to answer is not taken for a silent one before the
	// first answer to a ping of it can be there.
	made time.Duration
	// begun is when its making was begun, at the client's end; zero where that is not known.
	// The machine may have slept in the middle of it (durable.slept).
	begun time.Time
	// name and from, for the log: the way in, as "reality:8443", and the
	// client's address; "" where not known.
	name string
	from string
	// sent, if not nil, is what the log says at the way's end of what this end sent on
	// it (sends).
	sent func() []any
	// takes, if not nil, is how much goes on it in a moment: as much is to wait for it (room.go).
	takes func() int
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
	if d.cfg.sleeps {
		awake.Since(now) // a look at the clocks, for a later sleep to be told by
	}
	w := &way{rw: rw, wake: make(chan struct{}, 1), done: make(chan struct{}), read: make(chan struct{}), closed: make(chan struct{}), reached: make(chan struct{}, 1), onLost: onLost, onChoke: o.onChoke, last: last, leaves: o.leaves, times: o.times && !o.short, pads: o.pads, fills: o.fills, meter: o.meter, news: o.news, ports: o.ports, ownPorts: o.ownPorts, shown: o.shown, onMost: o.onMost, name: o.name, from: o.from, sent: o.sent, inAMoment: o.takes, short: o.short, bundle: o.bundle, rtt: o.rtt, made: min(o.made, madeMost), begun: o.begun, began: now, heard: now, progress: now}
	if w.begun.IsZero() {
		w.begun = now
	}
	if o.limits != nil {
		w.usage = func() limits.Carried {
			lived, carried, _, count := d.state(w)
			return limits.Carried{Packets: count.Passed, Bytes: carried, Lived: lived}
		}
		w.limits, w.limited = o.limits, o.limits.Carries(now, w.usage)
	}
	w.flow.first = int(roomFirst * max(w.made.Seconds(), 1))
	switch {
	case d.cfg.yields: // the client's end
	case o.quic:
		w.flow.loose = burstsFrom
	default:
		w.flow.loose = quickFrom
	}
	d.asBefore(w, now)
	if w.pads && (!w.last || padOverDNS) {
		w.padFirst = padFirst
	}
	if w.fills && (w.pads || w.short) && !w.last {
		w.ask, w.mayAsk = o.ask, o.mayAsk
		w.proving = (w.ask > 0 || w.mayAsk) && !o.instead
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
	if w.short {
		w.firstPing = now.Add(shortPings)
	}
	if len(d.ways) == 0 && d.next > peerHas {
		// No way carried what was under way: all that the far end has
		// not had goes again.
		d.resend = []span{{peerHas, d.next}}
	}
	d.notePeerHas(peerHas, now.Add(-d.lag), now)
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
	if o.instead && d.primary != nil {
		// Nothing came on it any more at the end that says so: the other
		// may not know.
		d.passOver(d.primary)
		d.primary = w
	}
	if d.primary == nil || d.primary.last && (!last && !w.proving || d.primary.stalled) {
		// A way that is not over DNS takes the session's bytes from
		// one that is as soon as it comes: it was just made, and so it
		// works, unless it is being tried yet (proving). Should it stall, they go
		// back. So does a newer way over DNS from the one before.
		if d.primary != nil && !last {
			d.log.Debug("a way not over DNS carries the session", w.said()...)
		}
		d.primary = w
	}
	if w.short && !d.primary.short {
		// Where there is one, the network was seen to stop each connection after few
		// packets: the one the bytes go on would be too, and what is under way on the
		// others may never come. It goes on this one, now.
		for _, o := range d.ways {
			if !o.short && !o.last {
				d.addResend(o.spans())
			}
		}
		d.primary = w
	}
	d.relieve()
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
	asked := time.Now()
	idle := max(w.idleBefore(), 0)
	if w.askedAt.IsZero() {
		idle = asked.Sub(w.lastWord())
	}
	d.stopCarrying(w)
	d.mu.Unlock()
	w.kick()
	time.AfterFunc(leaveWait, func() {
		d.mu.Lock()
		late := !w.gone && w.lastWord().Before(asked)
		heard := d.lastWordSince(asked)
		d.mu.Unlock()
		if late && heard && w.limits != nil && d.sleptOn(w) == 0 {
			// Another answered, and it did not: the network stopped it as it was let go.
			w.limits.Stopped(w.began, idle, w.usage())
		}
		d.mu.Lock()
		late = !w.gone
		d.mu.Unlock()
		if late {
			d.log.Debug("the far end did not answer in time; the way is let go all the same", w.said()...)
			d.leave(w)
		}
	})
}

// lastWordSince reports whether anything came on any way of the session since t. Under
// mu.
func (d *durable) lastWordSince(t time.Time) bool {
	return slices.ContainsFunc(d.ways, func(w *way) bool { return !w.leaving && w.heard.After(t) })
}

// passOver has the session's other ways carry its bytes, what w had under
// way too, until w answers again: it is asked now, where it was not. (The one that
// took its place may be let go again, and one of short connections is asked seldom:
// for as long the next way to come had the session.) Under mu.
func (d *durable) passOver(w *way) {
	if w.stalls > 0 && w.heard.Sub(w.upSince) >= stallForgotten {
		w.stalls = 0
	}
	w.stalled = true
	w.stalls++
	if w.pingAt.IsZero() && !w.leaving {
		w.pingNow = true
		w.kick()
	}
	d.addResend(w.spans())
	if d.primary == w {
		d.primary = d.best()
	}
	d.kickCarriers()
}

// relieve has the session's bytes go on the best way there is where the one
// they go on is passed over while another answers: neither would carry them
// otherwise, until the first answers again. What went on a way after it was
// passed over, there being no other then, goes again too, and does not wait for
// that one to be given up. Under mu.
func (d *durable) relieve() {
	for _, w := range d.ways {
		if w.stalled && len(w.inflight) > 0 && d.usableBesides(w) {
			d.addResend(w.spans())
		}
	}
	if p := d.primary; p != nil && p.stalled && d.usableBesides(p) {
		d.primary = d.best()
	}
}

// blockedLook is how often a way is looked at while a write to it waits, and
// blockedLookPorts one that can go on over another port.
const (
	blockedLook      = 500 * time.Millisecond
	blockedLookPorts = 100 * time.Millisecond
)

// watchWrite watches w while a write to it waits, from now until the
// function returned is called: its writer, which looks whether the way
// answers, cannot meanwhile. A way that takes no more and on which nothing
// comes is passed over while another answers, and given up after
// deadAfter, as one whose ping goes unanswered.
func (d *durable) watchWrite(w *way) (stop func()) {
	began, every := time.Now(), blockedLook
	if w.ports != nil {
		every = blockedLookPorts
	}
	var mu sync.Mutex
	over := false
	var t *time.Timer
	look := func() {
		mu.Lock()
		defer mu.Unlock()
		if over {
			return
		}
		if why := d.blocked(w, began, time.Now()); why != nil {
			over = true
			go d.loseCounted(w, why, false)
			return
		}
		t.Reset(every)
	}
	mu.Lock()
	t = time.AfterFunc(every, look)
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
// and returns why it is to be given up, where it is.
func (d *durable) blocked(w *way, began, now time.Time) (why error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.gone || d.closed {
		return nil
	}
	w.look(now)
	since := began
	if last := w.lastWord(); last.After(since) {
		since = last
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
	if d.portStopped(w, since, now) {
		d.nextPort(w, now)
	}
	over := d.overslept(w, now)
	if w.onChoke != nil && !w.chokeSaid && (over || now.Sub(since) >= d.chokeAfter(w, now) && !d.trying(w, since, now)) {
		w.chokeSaid = true
		go w.onChoke(w)
	}
	if over && w.onChoke == nil || now.Sub(w.heard) >= d.deadAfter(w) {
		return w.silentWhy()
	}
	return nil
}

// deadAfter is how long nothing is heard on w before it is given up.
func (d *durable) deadAfter(w *way) time.Duration {
	switch {
	case w.short:
		return max(shortDead, 2*d.cfg.deadAfter)
	case w.last:
		return max(d.cfg.dnsDead, d.cfg.deadAfter)
	}
	return d.cfg.deadAfter
}

// ackAfter is how long what was read and received waits to be said on w, and how much of
// it, at the most.
func (d *durable) ackAfter(w *way) (delay time.Duration, step uint64) {
	if w != nil && w.short {
		return shortAcks, shortAckStep
	}
	return d.cfg.ackDelay, uint64(d.cfg.ackStep)
}

// portQuiet is since when nothing has come on the port w is on, an answer
// being due since asked: since then, since w went on to it, or since a packet
// last came.
func (w *way) portQuiet(asked time.Time) time.Time {
	since := asked
	if q := w.ports.Quiet(); q.After(since) {
		since = q
	}
	return since
}

// portSilentAfter is how long nothing comes on a port before w leaves it.
func (d *durable) portSilentAfter(w *way) time.Duration {
	return max(portSilent, 4*w.ports.RTT())
}

// portStopped reports whether w is to go on over another of its server's
// ports: an answer is due on it since asked, and nothing at all comes on the
// one it is on. Under mu.
func (d *durable) portStopped(w *way, asked, now time.Time) bool {
	return w.ports != nil && !w.leaving && w.lapsed == 0 && w.ports.InARow() < portsInARow && now.Sub(asked) < portsWithin &&
		now.Sub(w.portQuiet(asked)) >= d.portSilentAfter(w)
}

// asksPortAgain reports whether w is to be pinged once more on the port it is
// on, and in how long it is where not yet: a packet came on it since w was last
// pinged, and nothing since. Under mu.
func (d *durable) asksPortAgain(w *way, now time.Time) (in time.Duration, again bool) {
	quiet := w.ports.Quiet()
	if !quiet.After(w.lastPing) {
		return 0, false
	}
	return max(d.portSilentAfter(w)/2-now.Sub(quiet), 0), true
}

// nextPort has w go on over another of its server's ports; or of the device's, and another
// connection be made beside it (wayOptions.ownPorts). Under mu.
func (d *durable) nextPort(w *way, now time.Time) {
	w.movedAt = now
	w.ports.Stopped()
	d.log.Debug("nothing comes on the server's port any more though an answer is due: the way goes on over another", w.said("in a row", w.ports.InARow())...)
	if w.ownPorts && w.onChoke != nil && !w.chokeSaid && !w.leaving {
		w.chokeSaid = true
		go w.onChoke(w)
	}
}

// trying reports whether w, on which an answer is due since asked, may yet
// answer: on the port it is on, where packets came lately, or on another of its
// server's. It is not taken for silent meanwhile. Under mu.
func (d *durable) trying(w *way, asked, now time.Time) bool {
	return w.ports != nil && !w.leaving && w.lapsed == 0 && !asked.IsZero() && now.Sub(asked) < portsWithin &&
		(w.ports.InARow() < portsInARow || now.Sub(w.portQuiet(asked)) < d.portSilentAfter(w))
}

// dueSince is since when a word is due on w, the session's bytes having
// gone on it since it was last pinged: when the first of those that had no
// answer went, or something last came; zero while none is. More may go on it
// after it stopped, until there is no room on it. Under mu.
func (d *durable) dueSince(w *way) time.Time {
	if d.cfg.soonPing <= 0 || w.last || !w.dataAt.After(w.lastPing) {
		return time.Time{}
	}
	since := w.dataAt
	if w.inflightLen > 0 && w.progress.Before(since) {
		since = w.progress
	}
	if last := w.lastWord(); last.After(since) {
		return last
	}
	return since
}

// soonAfter is how long nothing comes on w, after bytes of the session's,
// before it is pinged.
func (d *durable) soonAfter(w *way) time.Duration {
	soon, rtt := d.cfg.soonPing, w.rtt
	if w.short {
		soon = max(soon, shortSoon)
	}
	if w.ports != nil {
		soon, rtt = min(soon, soonPingPorts), w.ports.RTT()
	}
	if w.spread > 0 {
		soon = time.Duration(float64(soon) * w.spread)
	}
	return max(soon, 2*rtt)
}

// chokeAfter is how long an answer is due on w before it is taken for
// choked. What of the session's is queued on the way does not make it longer:
// it comes through all the while, and is heard of (lastWord). What is queued on
// the line by the one in use does (behind). Under mu.
func (d *durable) chokeAfter(w *way, now time.Time) time.Duration {
	if w.short {
		return max(shortChokes, 4*w.ownRTT())
	}
	return max(d.cfg.chokeAfter, 4*w.ownRTT(), transport.BehindTimes*d.behind(w, now))
}

// behind is how long what goes on w, kept beside the way that carries the
// session, may wait behind what that one has on the line: as long as that one
// takes to answer now, or what goes on it to come. An upload that fills the line
// has some of what goes on w lost, too, and sent again one, two and four seconds
// later: w is not stopped for that. 0 where w carries the session itself, or that
// one is silent for so long that it may be stopped; or is over DNS and w is not: what
// waits there waits for queries to be asked, and the line is free. Under mu.
func (d *durable) behind(w *way, now time.Time) time.Duration {
	p := d.primary
	if p == nil || p == w || d.split || p.stalled || p.last && !w.last || p.silentFor(now) >= max(d.cfg.chokeAfter, 4*p.ownRTT()) {
		return 0
	}
	return max(p.takes(), p.silentFor(now), p.flow.takes(now))
}

// choked reports whether w is to be said to be choked now: an answer is due
// on it, for longer than one takes, and nothing has come since; of one that
// can go on over other ports, those tried in a row being silent too. Under mu.
func (d *durable) choked(w *way, now time.Time) bool {
	if w.onChoke == nil || d.cfg.chokeAfter <= 0 || w.chokeSaid || w.leaving || w.pingAt.IsZero() || d.trying(w, w.silentSince(), now) {
		return false
	}
	return w.movedAt.After(w.silentSince()) || now.Sub(w.owedSince()) >= d.chokeAfter(w, now)
}

// slept is for how long this end's machine slept since anything came on w; 0 where it did not.
// That w is silent is for that then, and says nothing of the network. So it is of one that was
// being made as the machine fell asleep, and was there once it woke: the far end had it before,
// and may have given it up. Under mu.
func (d *durable) slept(w *way, now time.Time) time.Duration {
	if !d.cfg.sleeps {
		return 0
	}
	return awake.Through(w.begun, w.lastWord(), now)
}

// sleptOn is slept, now.
func (d *durable) sleptOn(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.slept(w, time.Now())
}

// lapseOf is for how long the machine slept where w's connection is no more for that (overslept);
// 0 where not.
func (d *durable) lapseOf(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return w.lapsed
}

// lapsesAfter is for how long nothing is said on w before it is no more: the far end's QUIC ends
// it then. Where TCP is below it is there for longer, but as good as gone: what the far end
// sent meanwhile its system sends again only after as long again as it was not answered. One over
// DNS the far end has for as long as any.
func (w *way) lapsesAfter() time.Duration {
	if w.last {
		return serverDurable.deadAfter
	}
	return quicIdle
}

// overslept reports whether the machine slept for so long that w's connection is no more, or not
// for long (lapsesAfter), and something is to go on it: another is made in its place at once
// then, and not once it was silent for a while, nor after its server's other ports, none of which
// knows it any more. Until something is to go it is left as it is: a phone in a pocket wakes for a
// moment now and then, and makes no connection for that. It is told once. Under mu.
func (d *durable) overslept(w *way, now time.Time) bool {
	if w.lapsed > 0 || w.chokeSaid || w.leaving || w.short || w.pingAt.IsZero() && w.inflightLen == 0 {
		return false
	}
	slept := d.slept(w, now)
	if slept == 0 || slept+now.Sub(w.lastWord()) < w.lapsesAfter() {
		return false
	}
	w.lapsed = slept
	return true
}

// silentWhy is why w is lost, nothing having come on it for too long. Under mu.
func (w *way) silentWhy() error {
	if w.lapsed > 0 {
		return errLapsed
	}
	return errSilent
}

// silentSince is since when w owes an answer to a ping and nothing has come:
// since the first went that was not answered, or since a word last came.
func (w *way) silentSince() time.Time {
	if last := w.lastWord(); last.After(w.askedAt) {
		return last
	}
	return w.askedAt
}

// owedSince is since when the answer under way is owed and nothing has come:
// since it was due, or since something else last came.
func (w *way) owedSince() time.Time {
	if last := w.lastWord(); last.After(w.owedAt) {
		return last
	}
	return w.owedAt
}

// stopCarrying marks w as being let go: the session's bytes go on the
// other ways from now on. Under mu.
func (d *durable) stopCarrying(w *way) {
	w.leaving = true
	if d.primary == w {
		d.primary = d.after(w)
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

// answersIn is how soon what goes on the session now is answered, as far as is known: as soon
// as the last was that did, and later by as long as an answer is due already and nothing
// came. 0 where nothing is known.
func (d *durable) answersIn() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	w, now := d.primary, time.Now()
	if w == nil {
		return 0
	}
	in := cmp.Or(w.flow.took, w.trip())
	if s := d.quietFor(w, now); s > max(quietUsual, cmp.Or(w.flow.path, w.trip())*3/2) {
		in += s
	}
	return in
}

// quietUsual is for how long nothing comes now and then on a way that carries something.
const quietUsual = 300 * time.Millisecond

// quietFor is for how long an answer is due on w, or more of what it brought, and nothing
// came; 0 where none is. Under mu.
func (d *durable) quietFor(w *way, now time.Time) time.Duration {
	since := d.dueSince(w)
	if !w.pingAt.IsZero() {
		since = w.owedSince()
	}
	if since.IsZero() {
		return 0
	}
	return max(now.Sub(since), 0)
}

// wayUse is how long w has carried the session, the bytes of the frames read and
// written on it, and when something of the session's last went on it: when it was made,
// for nothing yet.
func (d *durable) wayUse(w *way) (lived time.Duration, carried uint64, used time.Time) {
	d.mu.Lock()
	used = w.dataAt
	d.mu.Unlock()
	if used.IsZero() {
		used = w.began
	}
	return time.Since(w.began), w.carried.Load(), used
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
	quiet, idle, slept := time.Since(w.heard), w.idleBefore(), d.slept(w, time.Now())
	d.ways = slices.DeleteFunc(d.ways, func(o *way) bool { return o == w })
	d.notes(w)
	d.addResend(w.spans())
	if d.primary == w {
		d.primary = d.after(w)
	}
	for _, o := range d.ways {
		if o.place == w {
			o.place = nil
		}
	}
	if len(d.ways) == 0 {
		d.waitForWay()
	}
	d.kickCarriers()
	closed := d.closed
	left := len(d.ways)
	d.mu.Unlock()
	count, _ := w.meter.Count() // before it is closed
	var sent []any
	if w.sent != nil {
		sent = w.sent()
	}
	w.end()
	if closed {
		return
	}
	if lost {
		// A way that went silent lived until it was last heard.
		lived := time.Since(w.began)
		if errors.Is(err, errSilent) || errors.Is(err, errLapsed) {
			lived = max(lived-quiet, 0)
		}
		loss := &WayLoss{Err: err, Lived: lived, Carried: w.carried.Load(), Received: w.got.Load(), Silent: quiet, Left: left, Counted: counted && slept == 0, Slept: slept, Count: count, Told: w.told.Load(), Made: w.began, Idle: idle, Short: w.shorts(), sent: sent}
		if w.onLost != nil {
			// Whose way it was says it was lost, as the user reads it.
			go w.onLost(loss)
		} else {
			d.log.Debug("a way was lost", w.said(loss.attrs()...)...)
		}
	} else if errors.Is(err, errLeft) {
		d.log.Debug("a way was let go", w.said(append([]any{"ways left", left}, sent...)...)...)
	}
}

// said is what the log says of w: which way it is and whose, where known.
func (w *way) said(attrs ...any) []any {
	if w == nil {
		return attrs
	}
	if w.name != "" {
		attrs = append(attrs, "way", w.name)
	}
	if w.from != "" {
		attrs = append(attrs, "from", w.from)
	}
	return attrs
}

// lateSince is since when an answer is owed on a way of the session that is late
// with it, on the last of them; zero while none is. A way not heard of since then
// may have stopped with that one, which it was not asked to tell. Under mu.
func (d *durable) lateSince(now time.Time) (since time.Time) {
	for _, w := range d.ways {
		if !w.gone && !w.leaving && w.silentFor(now) >= d.stallAfter(w) && w.askedAt.After(since) {
			since = w.askedAt
		}
	}
	return since
}

// best is the way to carry the session's bytes in standby: of those that
// answer, one heard of since another was asked that is late (lateSince), of
// those one not over DNS, of those one that did not stop lately (settled), of
// those, at the server's end, one heard of just now (durableConfig.follows), and of
// those the quickest. Under mu.
func (d *durable) best() *way {
	now := time.Now()
	late := d.lateSince(now)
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
		case b.heard.After(late) != w.heard.After(late):
			if w.heard.After(late) {
				b = w
			}
		case b.last != w.last:
			dns, other := b, w
			if w.last {
				dns, other = w, b
			}
			if b = other; other.isTried(now) {
				b = dns
			}
		case b.short != w.short:
			// The one of short connections, but where the other was heard of since: it
			// may be over, and the word of that lost.
			many, one := b, w
			if w.short {
				many, one = w, b
			}
			if b = many; one.heard.Sub(many.heard) >= time.Second {
				b = one
			}
		case b.settled() != w.settled():
			if w.settled() {
				b = w
			}
		case d.cfg.follows > 0 && b.heard.Sub(w.heard).Abs() >= d.cfg.follows:
			// The far end may have let go the one that was not heard of since.
			if w.heard.After(b.heard) {
				b = w
			}
		case w.free() > 0 && (b.free() == 0 || w.free() < b.free()):
			b = w
		}
	}
	return b
}

// anewFor is how long after it was made a connection counts as the one that was made in
// another's place, at the server's end, which is not told.
const anewFor = 15 * time.Second

// tookPlace notes that w was made in old's place, over the same way.
func (d *durable) tookPlace(w, old *way) {
	d.mu.Lock()
	defer d.mu.Unlock()
	w.place = old
}

// after is what carries the session's bytes once w does no more: the connection that was
// made in its place over the same way, though it has answered nothing yet, for it was just
// made and takes as long as the one before; and where there is none, the best there is. The
// server knows such a one by the way it came in by. Under mu.
func (d *durable) after(w *way) (to *way) {
	for _, o := range d.ways {
		if o == w || o.leaving || o.stalled {
			continue
		}
		anew := o.place == w || d.cfg.follows > 0 && w.name != "" && o.name == w.name && o.began.After(w.began) && time.Since(o.began) < anewFor
		if anew && (to == nil || o.began.After(to.began)) {
			to = o
		}
	}
	return cmp.Or(to, d.best())
}

// reconsider moves the session's bytes off a way over DNS to any other
// that answers; and off any other way to one that takes much less time
// (muchSooner) than it does, one that came, or came back, since it took
// over, but never to a way over DNS. Not to one that stopped lately, until
// it has answered for a while (settled), nor off DNS to one that stopped
// again and again; and by how long that takes now, not how long it took
// once, against what the one in use takes without what waits on it (free);
// nor to one not heard of just now, which may have stopped since: it is
// asked first (answersNow). Ways alike stay as they are, and so does one that is
// made of short connections. Under mu.
func (d *durable) reconsider(now time.Time) {
	p := d.primary
	if p == nil {
		return
	}
	if p.last {
		var to *way
		for _, w := range d.ways {
			if w.last || w.isTried(now) || w.stalled || w.gone || w.leaving || w.stalls > 1 && !w.settled() || !w.answersNow(now) {
				continue
			}
			if to == nil || w.base() > 0 && (to.base() == 0 || w.base() < to.base()) {
				to = w
			}
		}
		if to != nil {
			d.primary = to
			d.letOn()
			d.log.Debug("a way not over DNS answers again and carries the session", to.said("rtt", to.base())...)
		}
		return
	}
	if p.base() == 0 || p.short {
		return
	}
	var to *way
	for _, w := range d.ways {
		if w == p || w.last || w.isTried(now) || w.stalled || w.gone || w.leaving || !w.settled() || !muchSooner(w.takes(), p.free()) || !w.answersNow(now) {
			continue
		}
		if to == nil || w.takes() < to.takes() {
			to = w
		}
	}
	if to != nil {
		d.primary = to
		d.log.Debug("a way that answers much sooner carries the session", to.said("rtt", to.takes(), "before", p.free(), "the way before", p.name)...)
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
		if o == w || o.stalled || o.gone || o.leaving || !o.settled() && !(w.last && o.stalls < 2) {
			continue
		}
		switch {
		case w.last && !o.last:
			return true
		case o.last && !w.last:
		case b > 0 && muchSooner(o.takes(), b):
			return true
		}
	}
	return false
}

// moves reports whether w, not over DNS, is to be kept though its ping is
// unanswered: what it carries still arrives, its ping waiting behind it,
// lately, and no trickle (movesLeast) since the ping went. It is slow, as the
// line is: another way would carry no more, and send again what is under way.
// Under mu.
func (d *durable) moves(w *way, now time.Time) bool {
	return !w.last && w.arrived.After(w.askedAt) && now.Sub(w.arrived) < d.stallAfter(w) &&
		float64(w.taken()-w.askedCame) >= movesLeast*now.Sub(w.askedAt).Seconds()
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
func (d *durable) notePeerHas(has uint64, at, now time.Time) {
	if has <= d.peerHas {
		return
	}
	d.peerHas = has
	d.resend = trimBelow(d.resend, has)
	for _, w := range d.ways {
		w.has(has, at, now)
	}
	d.kickCarriers() // there may be room on a way again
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
	d.received, d.cameAt = end, time.Now()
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

// ackSize is how long what an acknowledgement on w says is: how much was read, how much
// there is, and, where the far end is told, when the last of that came.
func (w *way) ackSize() int {
	if w.times {
		return 20
	}
	return 16
}

// ackFrom takes what the far end says it read and has, on w; at is when the last of that
// came. Under mu.
func (d *durable) ackFrom(p []byte, at, now time.Time) bool {
	read, has := binary.BigEndian.Uint64(p), binary.BigEndian.Uint64(p[8:])
	if has > d.next || read > has {
		return false
	}
	if read > d.acked {
		d.out.drop(int(read - d.acked))
		d.acked = read
		d.cond.Broadcast()
	}
	d.notePeerHas(has, at, now)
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
	in := frames{r: w.rw}
	defer in.rest()
	for {
		typ, p, err := in.next()
		if err != nil {
			d.lose(w, err)
			return
		}
		w.carries(3 + len(p))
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
		w.heard, w.chokeSaid = now, false
		if w.proving && w.provedBy(typ) {
			d.proved(w)
		}
		ok := true
		switch typ {
		case frameData:
			d.tallies(now)
			d.brought(w, now)
			d.follow(w, now)
			ok = len(p) > 8 && d.take(binary.BigEndian.Uint64(p), p[8:])
		case frameAck:
			ok = len(p) == w.ackSize() && d.ackFrom(p, d.farTime(w, p, now), now)
		case framePing:
			if ok = len(p) == 8; ok && !w.gone {
				w.pong, w.pongToken, w.pingedAt = true, binary.BigEndian.Uint64(p), now
				w.kick()
			}
		case framePong:
			if ok = len(p) == 8+w.ackSize(); !ok {
				break
			}
			at := d.farTime(w, p, now) // the ping's
			if tok := binary.BigEndian.Uint64(p); !w.pingAt.IsZero() && tok == w.pingToken {
				sample := now.Sub(w.pingAt)
				w.sample = sample
				if w.rtt == 0 {
					w.rtt = sample
				} else {
					w.rtt = (7*w.rtt + sample) / 8
				}
				switch {
				case !w.pingFree:
				case w.freeRTT == 0:
					w.freeRTT = sample
				default:
					w.freeRTT = (7*w.freeRTT + sample) / 8
				}
				if w.minRTT == 0 || sample < w.minRTT || now.Sub(w.minAt) > minRTTWindow {
					w.minRTT, w.minAt = sample, now
				}
				w.pingAt, w.askedAt = time.Time{}, time.Time{}
				w.askedOthers = false
				w.progress = now
				w.kick() // when it is pinged next is found anew
				for _, o := range d.ways {
					if o != w && !o.pingAt.IsZero() {
						o.kick() // it may be late, and this one answers
					}
				}
				w.passed(w.pingPut, w.pingGiven, at, now)
				if w.stalled {
					// What it took before it stopped says nothing of now.
					w.stalled, w.upSince = false, now
					w.minRTT, w.minAt = sample, now
					d.log.Debug("a way answers again", w.said("rtt", w.rtt)...)
					d.relieve()
				}
				d.reconsider(now)
				d.kickCarriers()
			}
			ok = d.ackFrom(p[8:], at, now)
		case frameClose:
			d.peerEnd = true
			d.cond.Broadcast()
		case framePad:
			if ok = w.pads || w.short && w.askedFor > 0; w.askedFor > 0 {
				d.brought(w, now) // the rest of what was asked for is due
			}
		case frameFill:
			if ok = w.fills && len(p) == 4; ok && !w.gone {
				n := int(min(binary.BigEndian.Uint32(p), uint32(fillMost-w.filled)))
				w.fillLeft, w.filled = w.fillLeft+n, w.filled+n
				w.kick()
			}
		case frameWelcome:
			// A new session's answer, which comes before its bytes.
			var a welcome
			if a, ok = welcomeOf(p); ok {
				if ok = a.status == welcomeNew; ok && w.onMost != nil {
					go w.onMost(a.most)
				}
			}
		case frameLeave:
			if ok = w.leaves && len(p) == w.ackSize() && d.ackFrom(p, d.farTime(w, p, now), now); !ok || w.gone {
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

// brought notes that some of the session's bytes came on w: a word is due on it
// from now on (dueSince), which its writer, asleep until its next ping, is to
// know. Under mu.
func (d *durable) brought(w *way, now time.Time) {
	first := !w.dataAt.After(w.lastPing)
	if w.used(now); first && d.cfg.soonPing > 0 {
		w.kick()
	}
}

// follow has this end's bytes go on w from now on, on which some of the far end's just came,
// where nothing came for d.cfg.follows on the way they go on, nor any word of what is under
// way there: the far end has let that one go, and its word of it was lost, as where a network
// stops each connection after a second or two. What is under way there goes again. Under mu.
func (d *durable) follow(w *way, now time.Time) {
	p := d.primary
	if d.cfg.follows <= 0 || d.split || p == nil || p == w || w.gone || w.leaving || w.stalled ||
		now.Sub(p.heard) < d.cfg.follows || p.inflightLen > 0 && now.Sub(p.arrived) < d.cfg.follows {
		return
	}
	if d.primary = w; p.inflightLen > 0 {
		d.passOver(p)
	}
	d.kickCarriers()
}

// provedBy reports whether w, one that is being tried, is known to carry now that a frame of
// typ came on it: all it was filled with did; or, at the server's end, the client has its
// bytes go on it, or did not ask for it to be filled.
func (w *way) provedBy(typ byte) bool {
	switch {
	case !w.mayAsk:
		return w.askedFor > 0 && w.got.Load() >= w.askedFor
	case typ == framePing:
		return w.filled == 0
	}
	return typ == frameData || typ == frameAck
}

// provesFor is how long a way that is being tried leaves the session to one over DNS at the
// most: one that answers for so long, on a slow line, carries.
const provesFor = 10 * time.Second

// isTried reports whether w is being tried yet (proving).
func (w *way) isTried(now time.Time) bool { return w.proving && now.Sub(w.began) < provesFor }

// proved has w, one that was tried, take the session from a way over DNS. Under mu.
func (d *durable) proved(w *way) {
	w.proving = false
	if p := d.primary; p == nil || !p.last || w.last || w.gone || w.leaving || w.stalled {
		return
	}
	d.log.Debug("a way not over DNS carries the session", w.said()...)
	d.primary = w
	d.kickCarriers()
}

// inUse is proved for w where whoever tried it takes it for one that carries.
func (d *durable) inUse(w *way) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w.proving {
		d.proved(w)
	}
}

// probeAfter is how long w may carry bytes that do not arrive before it is
// pinged; stallAfter, how long the ping may go unanswered before w is
// passed over.
func (d *durable) probeAfter(w *way) time.Duration {
	if w.short {
		return shortSoon
	}
	if w.rtt == 0 {
		return 500 * time.Millisecond
	}
	return max(300*time.Millisecond, 2*w.rtt)
}

func (d *durable) stallAfter(w *way) time.Duration {
	return max(d.cfg.stallMin, 4*w.trip())
}

// quietAfter is how long w may be silent with a ping unanswered, another
// way answering meanwhile, before it is given up; 0, never. A young way
// waits three times as long as the others take to answer now, if longer:
// on a line that is slow for a while, a way just made is not given up for
// being as slow as the others; more where it waits behind what the one in use
// has on the line (behind). Under mu.
func (d *durable) quietAfter(w *way, now time.Time) time.Duration {
	if d.cfg.quietDead <= 0 {
		return 0
	}
	if d.young(w, now) && d.cfg.youngQuiet > 0 {
		return max(min(d.cfg.youngQuiet, d.cfg.quietDead), 6*w.trip(), 3*d.othersTake(w, now), (transport.BehindTimes+1)*d.behind(w, now))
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
	if w.pingAt.IsZero() {
		return 0
	}
	if last := w.lastWord(); last.After(w.askedAt) {
		if s := now.Sub(last); s >= silentAfterWord {
			return s
		}
		return 0
	}
	return now.Sub(w.askedAt)
}

// lateIn is in how long w, on which a ping is unanswered, is late with it, if
// nothing comes until then: silentFor as long as stallAfter. Under mu.
func (d *durable) lateIn(w *way, now time.Time) time.Duration {
	if last := w.lastWord(); last.After(w.askedAt) {
		return max(d.stallAfter(w), silentAfterWord) - now.Sub(last)
	}
	return d.stallAfter(w) - now.Sub(w.askedAt)
}

// silentAfterWord is how long nothing comes on a way that owes an answer,
// something else having come since it was asked, before it counts as silent:
// a network that stops it may do so between the two.
const silentAfterWord = 1500 * time.Millisecond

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
	if o == w || o.gone || o.leaving || w.pingAt.IsZero() || !o.heard.After(w.askedAt) {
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

// owes is since when an answer is due on w and nothing came on it, zero where none is; when
// something last came, or was last known to have; and whether w is over (seated).
func (d *durable) owes(w *way) (since, heard time.Time, spare bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if heard = w.lastWord(); w.arrived.After(heard) {
		heard = w.arrived // said on another
	}
	if w.gone {
		return time.Time{}, heard, true
	}
	if !w.pingAt.IsZero() {
		since = w.askedAt
	}
	for _, s := range w.inflight {
		if len(w.laid) > 0 && s.put >= w.laid[0].put {
			if since.IsZero() || s.at.Before(since) {
				since = s.at
			}
			break
		}
	}
	if !since.IsZero() && heard.After(since) {
		since = heard
	}
	return since, heard, false
}

// ask pings w now, and says how long its answer may take.
func (d *durable) ask(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !w.gone && w.pingAt.IsZero() {
		w.pingNow = true
		w.kick()
	}
	return seatOwes + 2*w.rtt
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

// wayState is how w stands: when it was made and last heard, how long it has
// owed an answer and had none, and what came and was taken on it; ok false once
// it is gone.
func (d *durable) wayState(w *way) (own transport.OwnWay, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w == nil || w.gone {
		return transport.OwnWay{}, false
	}
	return transport.OwnWay{Begun: w.begun, Made: w.began, Heard: w.heard, Silent: w.silentFor(time.Now()), Received: w.got.Load(), Taken: w.taken(), Carried: w.carried.Load(), Shown: w.shown, Idle: w.idleBefore(), Short: w.shorts()}, true
}

// proof is what is known of whether w carries more than its first bytes
// (transport.Prover).
func (d *durable) proof(w *way) (transport.Proof, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if w == nil || !w.fills || w.last || w.askedFor == 0 && w.ask == 0 {
		return transport.Proof{}, false
	}
	asked, now := max(w.askedFor, uint64(w.ask)), time.Now()
	count, _ := w.meter.Count()
	w.look(now)
	return transport.Proof{Asked: asked, Came: min(w.got.Load(), asked), Begun: w.begun, Made: w.began, Heard: w.lastWord(), RTT: w.trip(), Behind: d.behind(w, now), Gone: w.gone, Count: count}, true
}

// moving reports whether w is silent, an answer being due on it, and may yet
// answer on another of its server's ports.
func (d *durable) moving(w *way) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !w.gone && !w.pingAt.IsZero() && d.trying(w, w.silentSince(), time.Now())
}

// isChoked reports whether w is silent though an answer is due on it, and
// was told to be (wayOptions.onChoke).
func (d *durable) isChoked(w *way) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !w.gone && w.chokeSaid
}

// heardSince reports whether w was found to carry after t (lastWord).
func (d *durable) heardSince(w *way, t time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	w.look(time.Now())
	return w.lastWord().After(t)
}

// state is how long w lived, until it was last heard, what its frames
// carried, and came, and what went and came on the wire.
func (d *durable) state(w *way) (lived time.Duration, carried, got uint64, count wire.Count) {
	d.mu.Lock()
	lived = max(w.heard.Sub(w.began), 0)
	d.mu.Unlock()
	count, _ = w.meter.Count()
	return lived, w.carried.Load(), w.got.Load(), count
}

// answered reports whether any of the session's ways answers: one neither
// passed over nor late with an answer, and heard of since another was asked that
// is late (lateSince).
func (d *durable) answered() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	late := d.lateSince(now)
	for _, w := range d.ways {
		if !w.gone && !w.leaving && !w.stalled && w.silentFor(now) < d.stallAfter(w) && w.heard.After(late) {
			return true
		}
	}
	return false
}

// holding reports whether w carries the session and answers: it is not
// gone nor being let go, and not late with an answer.
func (d *durable) holding(w *way) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return w != nil && !w.gone && !w.leaving && w.silentFor(time.Now()) < d.stallAfter(w)
}

// ack adds a frame to b that says, on w, what this end read and has: an answer to a ping,
// with when that came, where typ is framePong. Under mu.
func (d *durable) ack(b []byte, w *way, typ byte) []byte {
	size, at := w.ackSize(), d.cameAt
	if typ == framePong {
		size, at = 8+size, w.pingedAt
	}
	b = append(b, typ, 0, byte(size))
	if typ == framePong {
		b = binary.BigEndian.AppendUint64(b, w.pongToken)
	}
	b = binary.BigEndian.AppendUint64(b, d.consumed)
	b = binary.BigEndian.AppendUint64(b, d.received)
	if w.times {
		b = binary.BigEndian.AppendUint32(b, d.clock(at))
	}
	d.toldRead, d.toldHas, d.since = d.consumed, d.received, time.Time{}
	return b
}

func (d *durable) writeLoop(w *way) {
	// What is ready goes in one write, as many frames as there are up to
	// writeBatch bytes: a way below that speaks TLS sends it in records
	// of its own size, as a web server's answer goes, and not a small
	// record for each frame.
	// Over DNS writes are small, as much as goes at a turn (room.go): what is
	// in one is sent in its order, however soon something smaller comes after
	// it. And so are the frames, whose bytes are read once the whole frame
	// has come.
	most, chunk := writeBatch, uint64(dataChunk)
	var batch []byte // borrowed, from when the way wakes until it waits again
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
		w.carries(len(batch))
		batch = batch[:0]
		return true
	}
	var borrowed *[]byte
	rest := func() {
		*borrowed = batch[:0]
		batches.Put(borrowed)
		borrowed, batch = nil, nil
	}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		borrowed = batches.Get().(*[]byte)
		batch = (*borrowed)[:0]
		for {
			d.mu.Lock()
			if w.gone || d.closed {
				d.mu.Unlock()
				rest()
				return
			}
			now := time.Now()
			if w.last {
				_, turn := w.ahead()
				most, chunk = turn, uint64(turn)
			}
			if w.finish {
				// The far end has said all it will on the way: the last
				// ack, so that it knows what arrived, then the way is
				// closed.
				batch = d.ack(batch, w, frameAck)
				d.mu.Unlock()
				if _, err := w.rw.Write(batch); err == nil {
					w.carries(len(batch))
				}
				rest()
				d.drop(w, errLeft, false, false)
				return
			}
			if w.sayLeave {
				batch = d.ack(batch, w, frameLeave)
				w.sayLeave = false
			}
			if w.ask > 0 {
				batch = append(batch, frameFill, 0, 4)
				batch = binary.BigEndian.AppendUint32(batch, w.ask)
				w.askedFor, w.ask, w.dataAt = uint64(w.ask), 0, now
			}
			if w.pong {
				batch = d.ack(batch, w, framePong)
				w.pong = false
			} else if delay, step := d.ackAfter(w); (d.consumed > d.toldRead || d.received > d.toldHas) && d.ackWay() == w &&
				(d.consumed-d.toldRead >= step || d.received-d.toldHas >= step || now.Sub(d.since) >= delay) {
				batch = d.ack(batch, w, frameAck)
			}
			sent := 0
			// What is to go again goes first: the far end holds what came
			// after it, and cannot say it has that until this comes. Where
			// such is all that the way has under way (it was let go, or one
			// of two in split, that had bytes before its own), only the
			// answer to a ping after it tells that it came, and that there
			// is room.
			if d.mayCarry(w) {
				var s span
				again := false
				room := d.roomOn(w, now)
				chunk := min(chunk, uint64(step(room)))
				switch {
				case w.flow.under >= room:
					if !d.tells(w) {
						w.pingNow = true
					}
				case len(d.resend) > 0:
					again = true
					s = d.resend[0]
					s.to = min(s.to, s.from+chunk)
					if d.resend[0].from = s.to; d.resend[0].from == d.resend[0].to {
						d.resend = d.resend[1:]
					}
					d.resent += s.to - s.from
				case d.next < d.written:
					s = span{d.next, min(d.written, d.next+chunk)}
					d.next = s.to
				}
				if n := int(s.to - s.from); n > 0 {
					batch = append(batch, frameData, byte((8+n)>>8), byte(8+n))
					batch = binary.BigEndian.AppendUint64(batch, s.from)
					batch = d.out.appendTo(batch, int(s.from-d.acked), n)
					w.goes(s, again, d.next < d.written || len(d.resend) > 0 || len(d.queue) > 0, now)
					d.tallies(now)
					sent = n
					d.letOn()
				}
			}
			if sent == 0 && w.fillLeft > 0 && !w.leaving {
				// Nothing of the session's is to go: some of what the way
				// is to be filled with.
				n := min(w.fillLeft, dataChunk)
				w.fillLeft -= n
				batch = append(batch, framePad, byte(n>>8), byte(n))
				batch = append(batch, make([]byte, n)...)
				sent = n
			}
			w.look(now)
			if !w.pingAt.IsZero() {
				w.pingNow = false
				switch asked := w.silentSince(); {
				case d.portStopped(w, asked, now):
					// And asks there at once.
					d.nextPort(w, now)
					w.pingAt, w.pingNow = time.Time{}, true
				case d.trying(w, asked, now):
					if in, again := d.asksPortAgain(w, now); again && in == 0 {
						w.pingAt, w.pingNow = time.Time{}, true
					}
				}
			}
			due := d.dueSince(w)
			if every := d.pingAfter(w, now); w.pingAt.IsZero() && (w.lastPing.IsZero() && !now.Before(w.firstPing) ||
				(every > 0 && now.Sub(w.heard) >= every && now.Sub(w.lastPing) >= every) ||
				(w.inflightLen > 0 && now.Sub(w.progress) >= d.probeAfter(w)) ||
				(!due.IsZero() && now.Sub(due) >= d.soonAfter(w)) || w.pingNow) {
				if w.owedAt = now; !due.IsZero() {
					w.owedAt = due
				}
				if w.askedAt.IsZero() {
					w.askedAt, w.askedCame = now, w.taken()
				}
				w.pingAt, w.lastPing, w.pingToken, w.pingNow = now, now, uint64(now.UnixNano()), false
				w.pingFree = w.flow.under <= dataChunk
				w.pingPut, w.pingGiven = w.put, w.flow.give(0, w.flow.under > 0 && d.waiting() > 0, now)
				d.spreadPing(w)
				batch = append(batch, framePing, 0, 8)
				batch = binary.BigEndian.AppendUint64(batch, w.pingToken)
			}
			late := w.silentFor(now) >= d.stallAfter(w)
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
			if !w.pingAt.IsZero() && !w.stalled && now.Sub(w.askedAt) >= d.stallAfter(w) && d.answersBesides(w, now) && !d.moves(w, now) {
				d.passOver(w)
				d.log.Debug("a way does not answer; the others carry the session", w.said("rtt", w.rtt)...)
			}
			// Given up after deadAfter without a word, whatever the others
			// do; sooner only while another has answered as ways do for a
			// moment (answeredFor): this one is stopped, not the line
			// stalling. As a stall ends, every way answers again within a
			// moment of the first, or a few seconds where that is over DNS
			// (answeredForDNS).
			over := d.overslept(w, now)
			if w.onChoke != nil && over || d.choked(w, now) {
				w.chokeSaid = true
				go w.onChoke(w)
			}
			// One over DNS is made again as any that is lost.
			dead, counted := now.Sub(w.heard) >= d.deadAfter(w) || w.onChoke == nil && over, false
			if q := d.quietAfter(w, now); q > 0 && !w.pingAt.IsZero() && now.Sub(w.askedAt) >= q && now.Sub(w.lastWord()) >= q && !d.trying(w, w.silentSince(), now) && d.answeredEnough(w, now) {
				dead, counted = true, true
			}
			why := w.silentWhy()
			d.mu.Unlock()
			if dead {
				rest()
				d.loseCounted(w, why, counted)
				return
			}
			if sent == 0 {
				break
			}
			if len(batch) >= most && !flush() {
				rest()
				return
			}
		}
		flushed := flush()
		if rest(); !flushed {
			return
		}
		timer.Reset(d.nextWake(w))
		select {
		case <-w.wake:
		case <-timer.C:
		case <-w.done:
			return
		}
		w.wakes.Add(1)
	}
}

// nextWake is how long the writer of w may sleep: until an ack is due, a
// ping, a way is to be passed over, or given up. What else changes that has it
// woken (kick).
func (d *durable) nextWake(w *way) time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	next := d.deadAfter(w) - now.Sub(w.heard)
	owes, due := !w.pingAt.IsZero(), d.dueSince(w)
	if w.lastPing.IsZero() {
		next = min(next, w.firstPing.Sub(now))
	}
	if every := d.pingAfter(w, now); every > 0 && !w.lastPing.IsZero() {
		if !owes {
			// One goes once nothing was heard for that long, nor asked.
			next = min(next, max(every-now.Sub(w.heard), every-now.Sub(w.lastPing)))
		}
		if d.young(w, now) {
			// Its youth ends: pings come less often from then on.
			next = min(next, max(d.cfg.youngFor-now.Sub(w.began), time.Millisecond))
		}
	}
	// Once late, or past its quiet time, a silent way is looked at again
	// now and then: whether it is passed over, or given up, turns on
	// whether another answers meanwhile.
	if owes && !w.stalled {
		if left := d.stallAfter(w) - now.Sub(w.askedAt); left > 0 {
			next = min(next, left)
		} else {
			next = min(next, silentLook)
		}
	}
	if owes && !w.askedOthers {
		if left := d.lateIn(w, now); left > 0 {
			next = min(next, left)
		}
	}
	if q := d.quietAfter(w, now); q > 0 && owes {
		if left := max(q-now.Sub(w.askedAt), q-now.Sub(w.lastWord())); left > 0 {
			next = min(next, left)
		} else {
			next = min(next, silentLook)
		}
	}
	if w.inflightLen > 0 && !owes {
		next = min(next, d.probeAfter(w)-now.Sub(w.progress))
	}
	if !due.IsZero() && !owes {
		next = min(next, d.soonAfter(w)-now.Sub(due))
	}
	if w.meter != nil && (owes || !due.IsZero()) {
		// A word is due: whether its connection carries is looked at.
		next = min(next, max(lookAfter-now.Sub(w.heard), lookEvery))
	}
	switch asked := w.silentSince(); {
	case !owes:
	case d.trying(w, asked, now):
		next = min(next, d.portSilentAfter(w)-now.Sub(w.portQuiet(asked)), portsWithin-now.Sub(asked))
		if in, again := d.asksPortAgain(w, now); again {
			next = min(next, in)
		}
	case w.onChoke != nil && !w.chokeSaid && !w.leaving:
		next = min(next, max(d.chokeAfter(w, now)-now.Sub(w.owedSince()), 0))
	}
	if d.cfg.queued > 0 && !w.last && d.waiting() > 0 && d.mayCarry(w) {
		room := d.roomOn(w, now)
		if in := w.flow.more(max(room/32, dnsTurn/4), room); in > 0 {
			next = min(next, in) // for a quarter of a step, and more on a quick way
		}
	}
	if !d.since.IsZero() && d.ackWay() == w {
		delay, _ := d.ackAfter(w)
		next = min(next, delay-now.Sub(d.since))
	}
	return max(next, time.Millisecond)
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
	instead  bool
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
	if h.instead {
		p[1] |= helloInstead
	}
	copy(p[2:], h.id[:])
	binary.BigEndian.PutUint64(p[2+idSize:], h.received)
	return writeFrame(w, frameHello, p[:])
}

func readHello(r io.Reader) (hello, error) {
	h, short, err := readFirst(r)
	if err == nil && short != nil {
		err = errProtocol
	}
	return h, err
}

// readFirst reads the client's first frame on a connection: a hello, or what one of the
// many short ones of a way says (frameShort).
func readFirst(r io.Reader) (h hello, short []byte, err error) {
	in := frames{r: r}
	defer in.rest()
	typ, p, err := in.next()
	if err != nil {
		return hello{}, nil, err
	}
	if typ == frameShort {
		return hello{}, slices.Clone(p), nil
	}
	if typ != frameHello || len(p) != helloSize || p[0] != helloVersion {
		return hello{}, nil, errProtocol
	}
	h.join = p[1]&helloJoin != 0
	h.split = p[1]&helloSplit != 0
	h.instead = p[1]&helloInstead != 0
	copy(h.id[:], p[2:])
	h.received = binary.BigEndian.Uint64(p[2+idSize:])
	return h, nil, nil
}

// welcome is the server's answer to a hello.
type welcome struct {
	status   byte
	received uint64
	// most is how many connections the device may have over the way at once, 0 for any
	// number: said to a client that knows of it, where there is such a bound.
	most int
}

func writeWelcome(w io.Writer, a welcome) error {
	p := make([]byte, welcomeSize, welcomeSize+2)
	p[0] = a.status
	binary.BigEndian.PutUint64(p[1:], a.received)
	if a.most > 0 {
		p = binary.BigEndian.AppendUint16(p, uint16(min(a.most, 1<<16-1)))
	}
	return writeFrame(w, frameWelcome, p)
}

func readWelcome(r io.Reader) (welcome, error) {
	in := frames{r: r}
	defer in.rest()
	typ, p, err := in.next()
	if err != nil {
		return welcome{}, err
	}
	a, ok := welcomeOf(p)
	if typ != frameWelcome || !ok {
		return welcome{}, errProtocol
	}
	return a, nil
}

// welcomeOf reads what a welcome says.
func welcomeOf(p []byte) (a welcome, ok bool) {
	if len(p) != welcomeSize && len(p) != welcomeSize+2 || p[0] > welcomeGone {
		return welcome{}, false
	}
	a = welcome{status: p[0], received: binary.BigEndian.Uint64(p[1:])}
	if len(p) > welcomeSize {
		a.most = int(binary.BigEndian.Uint16(p[welcomeSize:]))
	}
	return a, true
}
