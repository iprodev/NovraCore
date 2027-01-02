// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtaci/smux"

	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// shared is the session that the stages of one engine's chains to the same
// server, for the same user, have together in one lane: each carries it
// over its own way. It ends when the last of them lets it go, unless one of
// them was chosen by the engine; then it waits a while for a chain to take
// it up.
type shared struct {
	mu      sync.Mutex
	cs      *clientSession
	holders int
	serving bool
	waiting *time.Timer
}

// Close implements io.Closer: the keeper's end ends the session.
func (sh *shared) Close() error {
	sh.mu.Lock()
	cs := sh.cs
	sh.cs = nil
	if sh.waiting != nil {
		sh.waiting.Stop()
		sh.waiting = nil
	}
	sh.mu.Unlock()
	if cs != nil {
		cs.close()
	}
	return nil
}

// tunnel keeps a session open for a client stage, opening it on first use
// and again whenever the last one died. A session that can move is shared
// with the engine's other stages to the same server and user, each of
// which carries it over its own way and makes its way again when it is
// lost: the session goes on as long as one way carries it, and waits for
// one, for a while, when none does.
//
// Where the server keeps sessions that can move, a stage not over DNS has
// several of them, its lanes (transport.Env.Lanes), each over a connection
// of its own: what one connection carries arrives in order, so a byte of
// one stream waits behind every byte sent before it on the connection, a
// download's among them, and behind any of them lost and sent again. Each
// new stream goes on the lane least busy of those that answer as soon as any: what it
// moved lately and has under way, and its streams. Lane 0 is opened first, the others beside
// it, without holding anything up; each lane is shared with the other
// stages' lane of the same place, and renewed and made again on its own.
type tunnel struct {
	kind      string // of the stage: "scrambled", "cdn"
	dial      func(ctx context.Context) (*leg, error)
	keep      *transport.Keeper
	key       string
	split     bool
	last      bool // a way over DNS (way.last)
	renew     transport.Renewal
	wantLanes atomic.Int32            // lanes asked for, at least 1 (SetLanes raises it)
	log       *slog.Logger            // the stage's
	sessions  *slog.Logger            // its sessions', which other stages' ways carry too
	ways      func(transport.WayNews) // transport.Env.Ways
	heldAfter time.Duration           // transport.Env.HeldAfter
	prove     bool                    // transport.Env.Prove
	proveSize uint64                  // transport.Env.ProveSize
	trial     *transport.Gate         // transport.Env.Trial
	limits    func() *limits.Limits   // transport.Env.Limits
	makes     atomic.Int64            // how long making the last connection took
	nextTakes atomic.Int64            // and how many packets the next takes, as far as is known
	// part is how much of what the network lets a connection carry a short one's share is,
	// where that is not shortPart; noShorts, that the server takes none. whole is
	// transport.Env.Whole, and beside Env.Beside until the chain is in use.
	part     float64
	noShorts atomic.Bool
	// asks: a connection of the way's is opened with a request, which has room for the
	// session's first message (noise.Early).
	asks   bool
	whole  bool
	beside atomic.Bool
	seats  *transport.Seats // transport.Env.Seats
	// waitedFor, under mu, are those that judge waits for, the first the longest.
	waitedFor []*waited
	// quiet: the engine is leaving the stage, which makes its ways again
	// no more (Quiet).
	quiet atomic.Bool
	// proved: the stage's first way was asked to be filled.
	proved atomic.Bool

	mu      sync.Mutex
	lanes   []*lane
	closed  bool
	serving bool
	trouble chan struct{}
	done    chan struct{}
}

// lane is one of a tunnel's sessions.
type lane struct {
	n int // its place among the tunnel's lanes

	// opening is held while the lane's session is made, so that one is
	// made at a time.
	opening sync.Mutex

	// Under tunnel.mu.
	cs        *clientSession
	own       *way // the stage's own way in cs
	sh        *shared
	renewsFor *clientSession // the session renewing runs for
	starting  bool           // being opened beside lane 0
	moved     uint64         // what cs had moved at movedAt
	movedAt   time.Time
	rate      float64 // bytes a second it moved lately, smoothed
	// young is how many of its own ways in a row were lost young
	// (YoungFor), each counted (WayLoss.Counted).
	young int
	addr  netip.Addr // where its own way reached, where that can be told

	// newWay is told when it has another way of its own (renewing).
	newWay chan struct{}

	restoring atomic.Bool
	// freshening: another connection is being made in place of its own
	// way's (choked).
	freshening atomic.Bool
}

func newLane(n int) *lane { return &lane{n: n, newWay: make(chan struct{}, 1)} }

// look has the lane look at whether its way is to be made anew.
func (ln *lane) look() {
	select {
	case ln.newWay <- struct{}{}:
	default:
	}
}

// lanesWanted is how many lanes are asked for.
func (t *tunnel) lanesWanted() int { return int(t.wantLanes.Load()) }

// MaxLanes is the most lanes a tunnel has.
const MaxLanes = 4

// setup gives the tunnel what it dials with and what it is: the kind of its stage, and that
// one's log.
func (t *tunnel) setup(kind string, dial func(ctx context.Context) (*leg, error), env transport.Env, ks keys, log *slog.Logger) {
	t.kind, t.sessions = kind, cmp.Or(env.Logger, log).With("component", "session")
	t.dial, t.keep, t.key, t.split, t.renew, t.log, t.ways = dial, env.Keep, ks.id(), env.Split, env.Renew, log, env.Ways
	t.heldAfter, t.prove, t.proveSize, t.trial, t.limits = env.HeldAfter, env.Prove, env.ProveSize, env.Trial, env.Limits
	t.whole, t.seats = env.Whole, env.Seats
	t.beside.Store(env.Beside)
	t.wantLanes.Store(int32(min(max(env.Lanes, 1), MaxLanes)))
	t.lanes = []*lane{newLane(0)}
	t.trouble = make(chan struct{}, 1)
	t.done = make(chan struct{})
}

// How long is waited for what cannot be told to end at once: for a dial once
// its time is over; and for a connection to be closed as its kind is, a word to
// the far end among it. A write that a connection takes no more of holds both
// up, and would for ever: the sockets are closed under them then.
const (
	dialEnds   = 300 * time.Millisecond
	politeMost = 200 * time.Millisecond
)

// place is what a connection is made for, where the server lets the device have only so
// many (transport.Seats).
type place int

const (
	// toBegin: nothing goes without it, and where there is no room the server says so.
	toBegin place = iota
	// toReplace: it comes in another's place, and has the room that is left for such.
	toReplace
	// toAdd: it is one more, beside which there is to be room for another's replacement.
	toAdd
)

// errNoRoom: the server lets the device have no more connections over the way.
var errNoRoom = errors.New("session: the server lets the device have no more connections over this way")

// take counts the connection about to be made.
func (t *tunnel) take(ctx context.Context, what place) error {
	switch what {
	case toBegin:
		t.seats.Take()
		return nil
	case toAdd:
		if !t.seats.TryTake(1) {
			return errNoRoom
		}
		return nil
	}
	for {
		_, changed := t.seats.Room(0)
		if t.seats.TryTake(0) {
			return nil
		}
		// One that is only waited for, in case it answers yet (judge), gives its place.
		t.giveUpOne()
		select {
		case <-changed:
		case <-ctx.Done():
			return errNoRoom
		}
	}
}

// waited is a connection in whose place another was taken, waited for in case it answers yet
// (judge); up has it given up.
type waited struct{ up chan struct{} }

// giveUpOne has the one waited for longest be given up.
func (t *tunnel) giveUpOne() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.waitedFor) > 0 {
		close(t.waitedFor[0].up)
		t.waitedFor = t.waitedFor[1:]
	}
}

// connectOne makes a connection to the server, its packets counted. It
// returns soon after ctx is done, whatever the dial waits for, and what it
// returns is closed without waiting for what is under way on it.
func (t *tunnel) connectOne(ctx context.Context, what place) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	if err := t.take(ctx, what); err != nil {
		return nil, err
	}
	m := &wire.Meter{}
	phase.Listen(ctx, func() (phase.Whom, time.Time) {
		if c, _ := m.Count(); c.PacketsDown > 0 {
			return phase.Outside, time.Time{}
		}
		return phase.Nobody, time.Time{}
	})
	type dialled struct {
		l   *leg
		err error
	}
	done := make(chan dialled, 1)
	began := time.Now()
	go func() {
		l, err := t.dial(sockmark.Sparing(wire.With(ctx, m)))
		if d := shortOf(ctx); d != nil {
			d.begun.Store(int32(m.Begun()))
			if l != nil && l.said {
				l.asked = int(d.asked.Load())
			}
		}
		if l != nil {
			l.meter, l.close, l.begun = m, soonClosed(l.close, m, t.seats.Leave), began
			t.makes.Store(int64(time.Since(began)))
		} else {
			t.seats.Leave()
		}
		done <- dialled{l, err}
	}()
	select {
	case d := <-done:
		return d.l, d.err
	case <-ctx.Done():
	}
	select {
	case d := <-done:
		return d.l, d.err
	case <-time.After(dialEnds):
	}
	m.Cut()
	go func() {
		if d := <-done; d.l != nil {
			d.l.close()
		}
	}()
	return nil, ctx.Err()
}

// soonClosed closes a connection with polite, as its kind is closed, and then
// what it runs over, m's sockets: those too where polite takes longer than
// politeMost, which it is not waited for beyond; and then says so with over. It is
// done once.
func soonClosed(polite func(), m *wire.Meter, over func()) func() {
	var once sync.Once
	return func() {
		once.Do(func() {
			closed := make(chan struct{})
			go func() { polite(); close(closed) }()
			select {
			case <-closed:
			case <-time.After(politeMost):
			}
			m.Cut()
			over()
		})
	}
}

// nameOf is what a log calls the stage's way over l, as the server's does: its kind, and the
// port it goes to where there is one.
func (t *tunnel) nameOf(l *leg) string {
	if l.raw != nil && l.raw.RemoteAddr() != nil {
		if ap, err := netip.ParseAddrPort(l.raw.RemoteAddr().String()); err == nil && ap.Port() > 0 {
			return t.kind + ":" + strconv.Itoa(int(ap.Port()))
		}
	}
	return t.kind
}

// optionsOf are the options of the lane's own way in cs, over l. The stage's
// first way is filled by the server where that is asked for (Env.Prove), with
// as much as is asked for where the server knows how.
func (t *tunnel) optionsOf(ln *lane, cs *clientSession, l *leg) wayOptions {
	o := wayOptions{onLost: t.lost(ln, cs, addrOf(l), l.shown), last: t.last, leaves: l.leaves, pads: l.pads, fills: l.fills, times: l.times, meter: l.meter, news: l.news, ports: l.ports, ownPorts: l.ownPorts, shown: l.shown, limits: t.learned(), name: t.nameOf(l), sent: sentOn(l.raw), takes: takesOn(l.raw), begun: l.begun}
	if !t.last {
		o.made = tookOf(l)
		o.onChoke = func(w *way) { t.choked(ln, cs, w, false) }
	}
	if l.short != nil {
		// Its connections are seen to by themselves. The first there is filled with what
		// takes several of them, to see that short ones are of use.
		o.short, o.bundle, o.rtt, o.made, o.limits = true, l.short, l.rtt, 0, nil
		if ln.n == 0 && t.prove && t.learned().ShortNew() && t.proved.CompareAndSwap(false, true) {
			o.ask = transport.ShortProofSize
		}
		return o
	}
	o.onMost = t.seats.Allow
	if ln.n == 0 && t.prove && t.proved.CompareAndSwap(false, true) {
		o.ask = transport.ProofSize
		if l.more {
			most := uint64(transport.ProofMost)
			if l.shorts {
				most = fillMost
			}
			o.ask = uint32(min(max(t.proveSize, transport.ProofSize), most))
		}
	}
	return o
}

// learned is what was learned, on the network the device is on now, of how much a
// connection like the tunnel's carries before the network stops it; nil, nothing.
func (t *tunnel) learned() *limits.Limits {
	if t.limits == nil || t.last {
		return nil
	}
	return t.limits()
}

// addrOf is the address l reached, where it can be told.
func addrOf(l *leg) netip.Addr {
	if l == nil || l.raw == nil {
		return netip.Addr{}
	}
	ra := l.raw.RemoteAddr()
	if ra == nil {
		return netip.Addr{}
	}
	if ap, err := netip.ParseAddrPort(ra.String()); err == nil {
		return ap.Addr().Unmap()
	}
	if a, err := netip.ParseAddr(ra.String()); err == nil {
		return a.Unmap()
	}
	return netip.Addr{}
}

// tell tells the engine of a way (transport.Env.Ways): not of ways over
// DNS, which hold or not as their resolvers do.
func (t *tunnel) tell(n transport.WayNews) {
	if t.ways != nil && !t.last {
		t.ways(n)
	}
}

// tellLeft tells the engine that own, which reached addr, is let go while it
// answers, or as far as is known, if it was not told of it as one that held.
func (t *tunnel) tellLeft(cs *clientSession, own *way, addr netip.Addr, lane int) {
	if cs == nil || cs.d == nil || own == nil || !cs.d.carries(own) || own.told.Swap(true) && own.bundle == nil {
		return
	}
	lived, carried, got, count := cs.d.state(own)
	t.tell(transport.WayNews{Left: true, Made: own.began, Addr: addr, Shown: own.shown, Lane: lane, Lived: lived, Carried: carried, Received: got, Count: count, Short: own.shorts()})
}

// againWait is how long a lane waits before it makes its way again, the last
// young of them having been lost young in a row: the first two not at all,
// then a second longer each time, to five. It goes on until the engine takes
// the session to another kind of way (Quiet).
func againWait(young int) time.Duration {
	return time.Duration(min(max(young-2, 0), 5)) * time.Second
}

// lane0 is the tunnel's first lane, the one the engine judges it by.
func (t *tunnel) lane0() *lane { return t.lanes[0] }

// Trouble implements transport.Troubler.
func (t *tunnel) Trouble() <-chan struct{} { return t.trouble }

func (t *tunnel) troubled() {
	select {
	case t.trouble <- struct{}{}:
	default:
	}
}

// Standing implements transport.Standing: the stage's own way carries its
// first lane's session and answers.
func (t *tunnel) Standing() bool {
	t.mu.Lock()
	ln := t.lane0()
	cs, own := ln.cs, ln.own
	t.mu.Unlock()
	if cs == nil || cs.dead() {
		return false
	}
	if cs.d == nil {
		return true
	}
	return cs.d.answers(own)
}

// RTT implements transport.Timed: how soon the stage's own way of its
// first lane answers.
func (t *tunnel) RTT() time.Duration {
	t.mu.Lock()
	ln := t.lane0()
	cs, own := ln.cs, ln.own
	t.mu.Unlock()
	if cs == nil || cs.d == nil {
		return 0
	}
	return cs.d.rttOf(own)
}

// Shares implements transport.Standing.
func (t *tunnel) Shares() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lane0().sh != nil
}

// Close lets the sessions go: the stage's ways no longer carry them, and a
// session ends if no other stage has it and none was chosen.
func (t *tunnel) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	close(t.done)
	type held struct {
		cs   *clientSession
		own  *way
		sh   *shared
		addr netip.Addr
		lane int
	}
	var all []held
	for _, ln := range t.lanes {
		if ln.cs != nil {
			all = append(all, held{ln.cs, ln.own, ln.sh, ln.addr, ln.n})
		}
		ln.cs, ln.own, ln.sh = nil, nil, nil
	}
	t.mu.Unlock()
	// Side by side: each says goodbye on its own way.
	var going sync.WaitGroup
	for _, h := range all {
		t.tellLeft(h.cs, h.own, h.addr, h.lane)
		going.Go(func() { t.letGo(h.cs, h.own, h.sh) })
	}
	going.Wait()
	return nil
}

// letGo lets cs go: own no longer carries it, and it ends if no other
// stage holds it (sh) and none was chosen; one chosen waits for the chain
// that takes over.
func (t *tunnel) letGo(cs *clientSession, own *way, sh *shared) {
	leave := func() {
		if cs.d != nil && own != nil {
			cs.d.leave(own)
		}
	}
	if sh == nil {
		cs.close()
		return
	}
	sh.mu.Lock()
	sh.holders--
	if sh.holders > 0 || sh.cs != cs {
		sh.mu.Unlock()
		leave()
		return
	}
	if !sh.serving || cs.dead() {
		// Ended over the way there is, which tells the server.
		sh.cs = nil
		sh.mu.Unlock()
		cs.close()
		return
	}
	// Chosen once: it waits for the chain that takes over.
	leave()
	t.log.Debug("session left for the way that takes over", own.said()...)
	var timer *time.Timer
	timer = time.AfterFunc(cs.d.cfg.linger, func() {
		sh.mu.Lock()
		mine := sh.waiting == timer && sh.holders == 0 && sh.cs == cs
		if mine {
			sh.cs, sh.waiting = nil, nil
		}
		sh.mu.Unlock()
		if mine {
			cs.close()
		}
	})
	sh.waiting = timer
	sh.mu.Unlock()
}

// Warm establishes the first lane's session now instead of on the first
// stream; the other lanes are opened beside it.
func (t *tunnel) Warm(ctx context.Context) error {
	_, err := t.session(ctx, t.lane0())
	return err
}

// OpenStream opens a stream to the server on the least busy lane,
// establishing a session first if there is none or the last one died.
func (t *tunnel) OpenStream(ctx context.Context) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		ln := t.pick()
		cs, err := t.session(ctx, ln)
		if err != nil {
			return nil, err
		}
		if cs.d != nil && cs.d.waylessFor() > 0 && !t.waitForWay(ctx, cs) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return nil, errNoWay
		}
		stream, err := cs.openStream(ctx)
		if err == nil {
			if cs.d != nil {
				return cs.d.watch(stream), nil
			}
			return stream, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		t.discard(ln, cs)
		if attempt == 1 {
			return nil, fmt.Errorf("session: open stream: %w", err)
		}
	}
}

// openStream opens a stream of cs, for as long as ctx lasts: its first frame
// may wait behind what the far end has not read yet.
func (cs *clientSession) openStream(ctx context.Context) (*smux.Stream, error) {
	type result struct {
		stream *smux.Stream
		err    error
	}
	opened := make(chan result, 1)
	go func() {
		stream, err := cs.mux.OpenStream()
		opened <- result{stream, err}
	}()
	select {
	case r := <-opened:
		return r.stream, r.err
	case <-ctx.Done():
		go func() {
			if r := <-opened; r.stream != nil {
				r.stream.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// streamWeight is what an open stream adds to how busy its lane is, in
// bytes a second: of lanes that moved alike, the one with fewer streams.
const streamWeight = 16 << 10

// laneAlike is how much later one lane may answer than another, besides half as long again,
// for the two to be alike.
const laneAlike = 100 * time.Millisecond

// pick is the lane a new stream goes on: of the lanes whose session is up
// and has a way, one that answers as soon as any, for one that stands still
// carries nothing, and is not busy; of those the least busy. The first lane
// while it is the only one.
func (t *tunnel) pick() *lane {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	best, least := t.lane0(), math.Inf(1)
	var in [MaxLanes]time.Duration // how soon each answers; 0, it is not to be taken
	var soonest time.Duration
	if own := best.own; own != nil && own.short && best.cs != nil && !best.cs.dead() && best.cs.d.waylessFor() == 0 {
		return best
	}
	for i, ln := range t.lanes {
		if cs := ln.cs; cs != nil && !cs.dead() && cs.d != nil && cs.d.waylessFor() == 0 {
			in[i] = max(cs.d.answersIn(), 1)
			if soonest == 0 || in[i] < soonest {
				soonest = in[i]
			}
		}
	}
	for i, ln := range t.lanes {
		if in[i] == 0 {
			continue
		}
		cs := ln.cs
		moved, backlog := cs.d.load()
		if ln.movedAt.IsZero() || moved < ln.moved {
			ln.moved, ln.movedAt = moved, now
		} else if dt := now.Sub(ln.movedAt).Seconds(); dt >= 0.05 {
			a := math.Exp(-dt)
			ln.rate = a*ln.rate + (1-a)*float64(moved-ln.moved)/dt
			ln.moved, ln.movedAt = moved, now
		}
		busy := ln.rate + float64(backlog) + float64(cs.mux.NumStreams()*streamWeight)
		if in[i] <= soonest*3/2+laneAlike && busy < least {
			best, least = ln, busy
		}
	}
	t.startLanesLocked()
	return best
}

// waitForWay waits for cs to have a way again, while it has been without
// one for less than wayWait; false if it did not come back in that time,
// or ctx, cs or the tunnel ended first.
func (t *tunnel) waitForWay(ctx context.Context, cs *clientSession) bool {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		w := cs.d.waylessFor()
		if w == 0 {
			return true
		}
		if w >= wayWait || cs.dead() {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.done:
			return false
		case <-tick.C:
		}
	}
}

// keeperKey names a lane's session in the engine's keeper: the first
// lane's as before lanes were.
func (t *tunnel) keeperKey(ln *lane) string {
	if ln.n == 0 {
		return "session " + t.key
	}
	return "session " + t.key + " lane " + strconv.Itoa(ln.n)
}

// session returns the lane's session: the one it has, the one another
// stage has with the server and user in the same lane, which its way then
// carries too, or a new one.
func (t *tunnel) session(ctx context.Context, ln *lane) (*clientSession, error) {
	ln.opening.Lock()
	defer ln.opening.Unlock()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	if ln.cs != nil && !ln.cs.dead() {
		cs := ln.cs
		t.mu.Unlock()
		return cs, nil
	}
	dead, deadSh := ln.cs, ln.sh
	ln.cs, ln.own, ln.sh = nil, nil, nil
	t.mu.Unlock()
	if dead != nil {
		if deadSh != nil {
			release(deadSh)
		}
		go dead.close() // the new one does not wait for it
	}
	what := toBegin
	if ln.n > 0 || t.beside.Load() {
		what = toAdd
	}
	l, err := t.connect(ctx, what)
	if err != nil {
		return nil, err
	}
	if !l.resume || t.keep == nil {
		cs, own, err := t.open(ln, l)
		if err != nil {
			return nil, err
		}
		return t.took(ln, cs, own, nil, l)
	}
	sh := t.keep.Get(t.keeperKey(ln), func() io.Closer { return &shared{} }).(*shared)
	for {
		sh.mu.Lock()
		cs := sh.cs
		if cs != nil && cs.dead() {
			sh.cs, cs = nil, nil
		}
		if cs == nil {
			cs, own, err := t.open(ln, l)
			if err != nil {
				sh.mu.Unlock()
				return nil, err
			}
			sh.cs = cs
			t.hold(sh)
			sh.mu.Unlock()
			return t.took(ln, cs, own, sh, l)
		}
		t.hold(sh)
		sh.mu.Unlock()
		own, err := t.join(ln, cs, l)
		if err == nil {
			t.log.Debug("this way carries the session too", "lane", ln.n)
			return t.took(ln, cs, own, sh, l)
		}
		release(sh)
		if !errors.Is(err, errGone) {
			return nil, err
		}
		// The server no longer has it: it ends for everyone, and a new
		// one begins over this leg, which the server keeps listening on.
		t.log.Info("the server no longer has the session; a new one begins", "lane", ln.n, "err", err)
		sh.mu.Lock()
		if sh.cs == cs {
			sh.cs = nil
		}
		sh.mu.Unlock()
		cs.close()
		l.resume = true
	}
}

// took makes cs, carried by own, the lane's session, unless the tunnel was
// closed meanwhile; then it is let go. The tunnel's other lanes are opened
// once the first has a session that can move.
func (t *tunnel) took(ln *lane, cs *clientSession, own *way, sh *shared, l *leg) (*clientSession, error) {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		t.letGo(cs, own, sh)
		return nil, net.ErrClosed
	}
	ln.cs, ln.own, ln.sh = cs, own, sh
	ln.moved, ln.movedAt, ln.rate = 0, time.Time{}, 0
	if own != nil {
		ln.addr = addrOf(l)
		t.tell(transport.WayNews{Addr: ln.addr, Lane: ln.n})
		t.heldLocked(ln, cs, own)
		t.outgrows(ln, cs, own, l)
	}
	t.renewForLocked(ln, cs, l)
	if want := t.lanesWanted(); ln.n == 0 && cs.d != nil && !t.last && len(t.lanes) < want {
		for n := len(t.lanes); n < want; n++ {
			t.lanes = append(t.lanes, newLane(n))
		}
	}
	t.saidUpLocked(ln, cs)
	t.startLanesLocked()
	t.mu.Unlock()
	return cs, nil
}

// saidUpLocked says, where more than one connection to the server was asked
// for, that one of them is up, and how many are; or, of the first, that the
// way carries no more than it. Under t.mu.
func (t *tunnel) saidUpLocked(ln *lane, cs *clientSession) {
	if t.lanesWanted() < 2 {
		return
	}
	if ln.n == 0 && (cs.d == nil || t.last) {
		why := "the server keeps no sessions that move"
		if t.last {
			why = "a way over DNS carries one"
		}
		t.log.Info("one connection to the server, not more: "+why, "asked", t.lanesWanted())
		return
	}
	up := 0
	for _, other := range t.lanes {
		if other.cs != nil && !other.cs.dead() {
			up++
		}
	}
	t.log.Info("a connection to the server is up", "connection", connectionOf(ln.n, t.lanesWanted()), "up", up)
}

// connectionOf names a lane as the user counts connections: "2 of 3".
func connectionOf(n, of int) string {
	return strconv.Itoa(n+1) + " of " + strconv.Itoa(of)
}

// laneAfter is how long after the first lane has its session the others
// are opened: between the two, at random.
var laneAfter = [2]time.Duration{2 * time.Second, 6 * time.Second}

func laneWait() time.Duration {
	lo, hi := laneAfter[0], laneAfter[1]
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)))
}

// startLanesLocked opens, beside, the lanes after the first that have no
// session, once the first has one, a few seconds later. Under t.mu.
func (t *tunnel) startLanesLocked() {
	if t.closed || len(t.lanes) < 2 || t.quiet.Load() {
		return
	}
	if own := t.lane0().own; own != nil && own.short {
		return // one of many connections is enough
	}
	if room, _ := t.seats.Room(1); room == 0 {
		return // the server lets the device have no more
	}
	if cs := t.lane0().cs; cs == nil || cs.dead() {
		return
	}
	for _, ln := range t.lanes[1:] {
		if ln.starting || ln.cs != nil && !ln.cs.dead() {
			continue
		}
		ln.starting = true
		go func() {
			// Not at once beside the first: a browser opens its next
			// connections to a site as the page asks for them, not all in
			// the same moment.
			if wait := laneWait(); wait > 0 {
				select {
				case <-time.After(wait):
				case <-t.done:
					t.mu.Lock()
					ln.starting = false
					t.mu.Unlock()
					return
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
			defer cancel()
			go func() {
				select {
				case <-t.done:
					cancel()
				case <-ctx.Done():
				}
			}()
			_, err := t.session(ctx, ln)
			if err != nil && !errors.Is(err, net.ErrClosed) {
				if !errors.Is(err, errNoRoom) {
					t.log.Info("a connection to the server could not be opened; tried again later", "connection", connectionOf(ln.n, t.lanesWanted()), "again in", laneRetry, "err", err)
				}
				// Tried again by the next stream, after a while.
				time.AfterFunc(laneRetry, func() {
					t.mu.Lock()
					ln.starting = false
					t.mu.Unlock()
				})
				return
			}
			t.mu.Lock()
			ln.starting = false
			t.mu.Unlock()
		}()
	}
}

// laneRetry is how long a lane that could not be opened waits before it is
// tried again.
var laneRetry = 10 * time.Second

// hold counts the tunnel among the holders of sh. Under sh.mu.
func (t *tunnel) hold(sh *shared) {
	sh.holders++
	if t.isServing() {
		sh.serving = true
	}
	if sh.waiting != nil {
		sh.waiting.Stop()
		sh.waiting = nil
	}
}

func (t *tunnel) isServing() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.serving
}

func release(sh *shared) {
	sh.mu.Lock()
	sh.holders--
	sh.mu.Unlock()
}

// open starts a session over l: one that can move if the server keeps
// them, else smux over the leg itself.
func (t *tunnel) open(ln *lane, l *leg) (*clientSession, *way, error) {
	if !l.resume {
		mux, err := smux.Client(l.conn, smuxConfig())
		if err != nil {
			l.close()
			return nil, nil, err
		}
		t.log.Debug("session established")
		return &clientSession{mux: mux, close: func() {
			mux.Close()
			l.close()
		}}, nil, nil
	}
	id, err := newID()
	if err != nil {
		l.close()
		return nil, nil, err
	}
	// The hello goes first and the session's bytes after it, without
	// waiting for the welcome: a new session has nothing to send again.
	if err := writeHello(l.conn, hello{id: id, split: t.split}); err != nil {
		l.close()
		return nil, nil, err
	}
	d := newDurable(clientDurable, t.sessions.With("lane", ln.n))
	d.split = t.split
	cs := &clientSession{d: d, id: id}
	own, err := d.attachWay(legConn{l}, 0, t.optionsOf(ln, cs, l))
	if err != nil {
		return nil, nil, err
	}
	mux, err := smux.Client(d, durableSmuxConfig())
	if err != nil {
		d.Close()
		return nil, nil, err
	}
	cs.mux = mux
	d.counts(mux.NumStreams)
	cs.close = func() { closeMux(mux, d) }
	t.log.Debug("session established; it can move", "lane", ln.n)
	return cs, own, nil
}

// join makes l carry cs too.
func (t *tunnel) join(ln *lane, cs *clientSession, l *leg) (*way, error) {
	return t.joinAs(ln, cs, l, false)
}

// joinAs is join; instead, l comes in place of the way that carried cs,
// which stopped. So it does, too, where none of the ways of cs answers now: the
// server may not know yet that they stopped, and keeps what it sent on one of
// them since for over a minute, unless it is told.
func (t *tunnel) joinAs(ln *lane, cs *clientSession, l *leg, instead bool) (*way, error) {
	instead = instead || !cs.d.answered()
	l.raw.SetDeadline(time.Now().Add(handshakeTimeout))
	err := writeHello(l.conn, hello{join: true, split: t.split, instead: instead && l.fills, id: cs.id, received: cs.d.hasReceived()})
	var answer welcome
	if err == nil {
		answer, err = readWelcome(l.conn)
	}
	l.raw.SetDeadline(time.Time{})
	if err != nil {
		l.close()
		return nil, err
	}
	if answer.status != welcomeJoined {
		// The leg stays open: the server waits for a new hello on it.
		return nil, errGone
	}
	if l.short == nil { // each of short ones was told by itself
		t.seats.Allow(answer.most)
	}
	o := t.optionsOf(ln, cs, l)
	o.instead = instead
	return cs.d.attachWay(legConn{l}, answer.received, o)
}

// lost is what the tunnel does when its own way in a lane's cs, which
// reached addr and showed the name shown, is lost: it tells the engine, notes
// whether the way was lost young, and makes the way again.
func (t *tunnel) lost(ln *lane, cs *clientSession, addr netip.Addr, shown string) func(error) {
	return func(err error) {
		var wl *WayLoss
		if errors.As(err, &wl) {
			t.log.Info("a way to the server was lost", append(append(wl.attrs(), countAttrs(wl.Count)...), "connection", connectionOf(ln.n, t.lanesWanted()))...)
			t.mu.Lock()
			switch {
			case wl.Lived >= YoungFor:
				ln.young = 0
			case wl.Counted:
				ln.young++
			}
			t.mu.Unlock()
			t.tell(transport.WayNews{Lost: true, Addr: addr, Shown: shown, Lane: ln.n, Lived: wl.Lived, Carried: wl.Carried, Received: wl.Received, Err: wl.Err, Counted: wl.Counted, Choked: wl.Counted && errors.Is(wl.Err, errSilent), Count: wl.Count, Told: wl.Told, Made: wl.Made, Idle: wl.Idle, Short: wl.Short})
		}
		t.restore(ln, cs)
	}
}

// restore makes the lane's way again when it was lost, until it carries
// cs again, cs ends, or the tunnel is closed or quiet. A way lost young is
// made again once, at once; after the second in a row, none is: the
// engine takes the session to another kind of way. The engine is told of
// trouble only for the first lane: the others follow it.
func (t *tunnel) restore(ln *lane, cs *clientSession) {
	if !ln.restoring.CompareAndSwap(false, true) {
		return
	}
	defer ln.restoring.Store(false)
	if ln.n == 0 {
		warn := time.AfterFunc(troubleAfter, func() {
			if !t.Standing() {
				t.troubled()
			}
		})
		defer warn.Stop()
	}
	wait := 250 * time.Millisecond
	for attempt := 1; ; attempt++ {
		t.mu.Lock()
		mine := ln.cs == cs && !t.closed
		own, young := ln.own, ln.young
		t.mu.Unlock()
		if !mine || cs.dead() || t.quiet.Load() {
			return
		}
		if attempt == 1 && own != nil && cs.d.carries(own) {
			// A way the tunnel had and let go (renewed) was lost: its
			// own carries the session.
			return
		}
		if pause := againWait(young); attempt == 1 && pause > 0 {
			t.log.Info("the way does not hold: it was lost seconds after it was made, again and again; it is made again after a pause",
				"in a row", young, "pause", pause, "connection", connectionOf(ln.n, t.lanesWanted()))
			if ln.n == 0 {
				t.troubled()
			}
			select {
			case <-time.After(pause):
			case <-t.done:
				return
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
		dialled := make(chan struct{})
		go func() {
			select {
			case <-t.done:
				cancel()
			case <-dialled:
			}
		}()
		l, err := t.connect(ctx, toBegin)
		close(dialled)
		cancel()
		if err == nil && !l.resume {
			l.close()
			err = errors.New("the server no longer keeps sessions that can move")
		}
		if err == nil {
			var own *way
			own, err = t.join(ln, cs, l)
			if err == nil {
				t.mu.Lock()
				if ln.cs == cs && !t.closed {
					ln.own, ln.addr = own, addrOf(l)
					t.heldLocked(ln, cs, own)
					t.outgrows(ln, cs, own, l)
					t.mu.Unlock()
					t.log.Info("the way came back; it carries the session again", "attempt", attempt, "connection", connectionOf(ln.n, t.lanesWanted()))
					t.tell(transport.WayNews{Addr: addrOf(l), Lane: ln.n})
					return
				}
				t.mu.Unlock()
				cs.d.leave(own)
				return
			}
			if errors.Is(err, errGone) {
				l.close()
				t.log.Info("the server no longer has the session; it ends", "lane", ln.n, "err", err)
				cs.close()
				return
			}
		}
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			// The user's time or traffic ran out meanwhile, or they
			// were turned off: there is nothing to come back to.
			t.log.Info("the server turns the user away; the session ends", "lane", ln.n, "err", err)
			cs.close()
			return
		}
		t.log.Info("the way is not back yet; tried again", "attempt", attempt, "connection", connectionOf(ln.n, t.lanesWanted()), "in", wait, "err", err)
		if attempt == 1 && ln.n == 0 {
			t.troubled()
		}
		select {
		case <-time.After(wait):
		case <-t.done:
			return
		}
		wait = min(2*wait, 5*time.Second)
	}
}

// renewCheck is how often a tunnel looks whether its way is due to be
// renewed.
var renewCheck = 10 * time.Second

// errNoRenewal says that the server cannot be asked to let a way go
// (noise.Leave): its ways are not renewed.
var errNoRenewal = errors.New("session: the server is of an older version and cannot let a way go; ways are not renewed")

// errOther says that the connection to be made anew was left for another meanwhile.
var errOther = errors.New("session: another connection took its place")

// renewForLocked starts renewing the lane's way in cs, where asked to and
// the server, by l, can let a way go. Under t.mu.
func (t *tunnel) renewForLocked(ln *lane, cs *clientSession, l *leg) {
	if !t.renew.On() && t.limits == nil || t.last || cs.d == nil || !l.leaves || ln.renewsFor == cs {
		return
	}
	ln.renewsFor = cs
	go t.renewing(ln, cs)
}

// pick is a value between r[0] and r[1], at random; 0 when r[1] is 0.
func pick[T ~int64 | ~uint64](r [2]T) T {
	if r[1] <= 0 {
		return 0
	}
	if r[1] <= r[0] {
		return r[1]
	}
	return r[0] + T(rand.Int64N(int64(r[1]-r[0])+1))
}

// timedIdles is how long after the session's last bytes one still takes another's place where
// the network stops each after a second or two (limits.Timed): the next bytes may come any
// moment, and would find it stopped.
const timedIdles = 2 * time.Second

// anewRetry is how long after a connection could not be made anew before the network
// stops the one there is it is tried again: twice as long after each more.
const anewRetry = 500 * time.Millisecond

// ahead is when making a connection anew is to begin so that it takes the place of the one
// there is after soon, or once that has carried much, 0 for not by either: sooner by as long
// as making one takes, and by as much as goes meanwhile where as much goes as did since the one
// there is was made, lived ago, which has carried so much; but by no more than half.
func ahead(soon time.Duration, much uint64, makes, lived time.Duration, carried uint64) (time.Duration, uint64) {
	soon -= min(makes, soon/2)
	if lived > 0 {
		much -= min(uint64(float64(carried)*makes.Seconds()/lived.Seconds()), much/2)
	}
	return soon, much
}

// aheadStep: ahead is looked at again each time a connection has carried half of what is
// left until it is due, and no less than this.
const aheadStep = 4 << 10

// renewing makes the lane's way anew when it is due, by tunnel.renew, or sooner,
// where it was learned that the network would stop it otherwise (tunnel.learned),
// until cs ends or is no longer the lane's. By what was learned one on which nothing
// of the session's went for so long is left as it is, stopped or not, until something
// does, and is made anew then: a phone in a pocket makes none.
func (t *tunnel) renewing(ln *lane, cs *clientSession) {
	every := renewCheck
	if a := t.renew.After[0]; a > 0 && a/4 < every {
		every = max(a/4, 10*time.Millisecond)
	}
	look := time.NewTimer(every)
	defer look.Stop()
	var (
		of       *way
		age      time.Duration
		carry    uint64
		failures int
		not      time.Time // before which one is not made anew by what was learned
		stale    bool      // it was idle for longer than what was learned lets it live
	)
	for {
		var reached <-chan struct{}
		if of != nil {
			reached = of.reached
		}
		lim := t.learned()
		_, _, changed := lim.Renew()
		select {
		case <-t.done:
			return
		case <-look.C:
		case <-reached:
		case <-ln.newWay:
		case <-changed:
		}
		look.Reset(every)
		t.mu.Lock()
		own, mine := ln.own, ln.cs == cs && !t.closed
		t.mu.Unlock()
		if !mine || cs.dead() {
			return
		}
		if own == nil || !cs.d.carries(own) || t.quiet.Load() {
			continue // being restored, or left
		}
		if own != of {
			of, failures, not, stale = own, 0, time.Time{}, false
			age, carry = pick(t.renew.After), pick(t.renew.Bytes)
		}
		now := time.Now()
		short, changes := t.goesShort(own, lim)
		if short && ln.n > 0 && cs.mux.NumStreams() == 0 {
			t.discard(ln, cs) // one lane is enough of many connections
			return
		}
		if changes {
			// The session goes over many short connections from now on, or over one again.
			if now.Before(not) {
				look.Reset(not.Sub(now))
				continue
			}
			// Where the short ones were stopped as well, however little each carries, the far
			// end may hear of it on none of them, and would keep what is due on those: the
			// one comes in their place.
			if _, err := t.renewWay(ln, cs, own, renewal{stale: true, instead: short || lim.NoShorts()}); err != nil && !errors.Is(err, errOther) {
				failures++
				not = now.Add(min(anewRetry<<min(failures-1, 7), time.Minute))
				look.Reset(not.Sub(now))
				t.log.Debug("the way could not be made anew over short connections, or one", "short", short, "lane", ln.n, "err", err)
				continue
			}
			look.Reset(0)
			continue
		}
		if short {
			continue // each is let go by itself
		}
		lived, carried, used := cs.d.wayUse(own)
		half, most, _ := lim.Renew()
		soon, much, idles := half, most, half
		switch makes := time.Duration(t.makes.Load()); {
		case lim.Trying(), half == 0 && most == 0:
		case lim.Timed():
			// The network counts from the first packet of a connection, and that went as long
			// before the way joined as making one takes: half of it all is over so much sooner.
			at := max(half-makes/2, limits.TimeLeast)
			soon, idles = max(at-makes, at/4), max(half, timedIdles)
		default:
			soon, much = ahead(half, most, makes, lived, carried)
			idles = soon
		}
		old, idle := soon > 0 && lived >= soon, now.Sub(used) >= idles
		learned := (old && !idle || much > 0 && carried >= much) && !now.Before(not)
		if !learned && (age == 0 || lived < age) && (carry == 0 || carried < carry) {
			if soon > 0 || much > 0 {
				next := every
				if !old {
					next = min(next, soon-lived)
				} else if lived < half {
					next = min(next, half-lived) // to see that it is stale
				}
				if left := not.Sub(now); left > 0 {
					next = min(next, left)
				} else {
					stale = stale || old && lived >= half
					if much > 0 {
						much = carried + max((much-carried)/2, aheadStep)
					}
					cs.d.tell(own, much, old, used)
				}
				look.Reset(next)
			}
			continue
		}
		silent, err := t.renewWay(ln, cs, own, renewal{stale: stale})
		if errors.Is(err, errOther) {
			look.Reset(0)
			continue
		}
		if err == nil {
			say := t.log.Info
			if learned && lim.Timed() {
				say = t.log.Debug // there is one every second
			}
			say("the way's connection was made anew", "after", lived.Round(100*time.Millisecond), "carried", carried, "connection", connectionOf(ln.n, t.lanesWanted()), "before the network stops it", learned && !silent)
			if learned && !silent {
				lim.Anew()
			}
			look.Reset(0) // the new one is looked at at once
			continue
		}
		if errors.Is(err, errNoRenewal) {
			t.log.Info(err.Error())
			return
		}
		// Not now: the old connection carries on, and a new one is
		// tried again a while later.
		failures++
		wait := min(time.Minute<<min(failures-1, 4), 15*time.Minute)
		if learned {
			wait = min(anewRetry<<min(failures-1, 7), time.Minute)
			not = time.Now().Add(wait)
			look.Reset(wait)
		} else {
			if age > 0 {
				age = lived + wait
			}
			if carry > 0 {
				carry = carried + 64<<20
			}
		}
		t.log.Debug("the way's connection could not be made anew", "lane", ln.n, "err", err, "again in", wait)
	}
}

// renewal is how a way's connection is made anew: stale, that the one there is was idle for
// so long that the network may have stopped it since; instead, that the new one comes in its
// place whatever it does.
type renewal struct{ stale, instead bool }

// goesShort reports whether the session is to go over short connections, and whether own
// is not as that says.
func (t *tunnel) goesShort(own *way, lim *limits.Limits) (short, changes bool) {
	_, short = t.overShort(lim)
	return short, short != own.short
}

// renewWay makes a new connection over the lane's way, joins it to cs,
// and lets old go once the new one carries the session.
//
// Where the one there is may have been stopped just now, for something is owed on it,
// or it was idle for longer than the network lets one live, or will be soon, as how says,
// the new one comes in its place: what went on it, either way, goes again at once. silent
// says that something was owed on one that was not idle: whether the network stopped it is
// told as of any (judge). errOther: another took the old one's place before it.
func (t *tunnel) renewWay(ln *lane, cs *clientSession, old *way, how renewal) (silent bool, err error) {
	began, within := time.Now(), handshakeTimeout
	if t.learned().Timed() {
		// The network may stop this one too, before it is up.
		within = t.freshIn(cs, old)
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	go func() {
		// Another may take its place first (choked), which is to be looked at then.
		look := time.NewTicker(50 * time.Millisecond)
		defer look.Stop()
		for {
			select {
			case <-t.done:
				cancel()
			case <-ctx.Done():
				return
			case <-look.C:
				if t.another(ln, cs, old) {
					cancel()
				}
			}
		}
	}()
	l, err := t.connect(ctx, toReplace)
	if err != nil {
		if t.another(ln, cs, old) {
			return false, errOther
		}
		return false, err
	}
	if !l.resume || !l.leaves {
		l.close()
		return false, errNoRenewal
	}
	owed := cs.d.owed(old, how.stale)
	over := context.AfterFunc(ctx, func() { l.raw.SetDeadline(time.Now()) })
	own, err := t.joinAs(ln, cs, l, owed || how.instead)
	if !over() && err == nil {
		// Called off as it was joined: its deadline may be past.
		cs.d.leave(own)
		return false, errOther
	}
	if err != nil {
		if errors.Is(err, errGone) {
			l.close()
		}
		if ctx.Err() != nil && t.another(ln, cs, old) {
			return false, errOther
		}
		return false, err
	}
	t.mu.Lock()
	if ln.cs != cs || t.closed || ln.own != old {
		t.mu.Unlock()
		cs.d.retire(own)
		return false, errOther
	}
	oldAddr := ln.addr
	ln.own, ln.addr = own, addrOf(l)
	t.heldLocked(ln, cs, own)
	t.mu.Unlock()
	cs.d.tookPlace(own, old)
	if owed && !how.stale {
		t.tell(transport.WayNews{Addr: addrOf(l), Lane: ln.n})
		go t.judge(ln, cs, old, oldAddr, began, false)
		return true, nil
	}
	t.tellLeft(cs, old, oldAddr, ln.n)
	cs.d.retire(old)
	return false, nil
}

// another reports whether another connection than own is the lane's in cs, or none is.
func (t *tunnel) another(ln *lane, cs *clientSession, own *way) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return ln.cs != cs || ln.own != own
}

// freshWithin is how long another connection made in place of a way's may
// take: a few round trips, no less than the first and no more than the
// second. Where it does not answer by then, the line may be stalling, or
// the network stop the kind of way: the engine tells which, with one of
// another kind. freshRetry is how long after it is tried again.
var freshWithin = [2]time.Duration{3 * time.Second, 8 * time.Second}

const freshRetry = time.Second

// freshBeside is how long one made in the place of one over HTTP/3 is waited for before
// another is begun beside it, freshMost at the most: it is made at the first silence there
// (wayOptions.ownPorts), and asks again after twice as long each time. Where it was the line
// that stood still, one begun a moment ago is answered as soon as that is over.
const (
	freshBeside = 1200 * time.Millisecond
	freshMost   = 3
)

// choked makes another connection beside the lane's own way, old, which went
// silent while an answer was due on it (wayOptions.onChoke), or, asked, that
// the engine wants made anew (Fresh), and once that answers has the session
// go on over it: what is open through the tunnel goes on too. A network that
// stops a connection after its first packets lets the next one through as
// far. Old is kept until then. Where it answers again meanwhile, the line
// had stalled; where neither does, the line stalls, and nothing is counted
// against the way. Until one of the two, or the way is lost, or left by the
// engine. One connection at a time is made so for the whole session
// (transport.Env.Trial); but where old is no more, the machine having slept
// (durable.overslept): that is known, no line stalls, and each lane has another
// at once.
func (t *tunnel) choked(ln *lane, cs *clientSession, old *way, asked bool) {
	if !ln.freshening.CompareAndSwap(false, true) {
		return
	}
	defer ln.freshening.Store(false)
	began := time.Now()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-t.done:
		case <-old.done:
		case <-ctx.Done():
		}
		cancel()
	}()
	lived, _, _, count := cs.d.state(old)
	attrs := append(countAttrs(count), "lived", roundTime(lived), "connection", connectionOf(ln.n, t.lanesWanted()))
	trial := t.trial
	if slept := cs.d.lapseOf(old); slept > 0 {
		asked, trial = true, nil
		t.log.Info("the device slept, and the connection is no more: another is made in its place", append(attrs, "slept", roundTime(slept))...)
	} else {
		t.log.Info("nothing comes on the connection any more though an answer is due: another is made beside it", attrs...)
	}
	for attempt := 1; ; attempt++ {
		if !trial.Enter(ctx) {
			return
		}
		t.mu.Lock()
		mine := ln.cs == cs && ln.own == old && !t.closed
		t.mu.Unlock()
		if !mine || cs.dead() || !cs.d.carries(old) || t.quiet.Load() {
			trial.Leave()
			return
		}
		err := errAnswersAgain
		if asked || !cs.d.heardSince(old, began) {
			err = t.freshWays(ctx, ln, cs, old, began, asked)
		}
		trial.Leave()
		if err == nil {
			return
		}
		if errors.Is(err, errAnswersAgain) {
			t.log.Info("the connection answers again: the line had stalled; it is kept, and nothing is counted", "after", roundTime(time.Since(began)), "connection", connectionOf(ln.n, t.lanesWanted()))
			return
		}
		t.log.Info("the connection made beside it does not answer either: the line may be stalling; nothing is counted", "attempt", attempt, "connection", connectionOf(ln.n, t.lanesWanted()), "err", err)
		if attempt == 1 && ln.n == 0 {
			t.troubled()
		}
		select {
		case <-time.After(freshRetry * time.Duration(min(attempt, 5))):
		case <-ctx.Done():
			return
		}
	}
}

// freshWays is freshWay, another begun beside it where old is over HTTP/3 (freshBeside). It
// returns once one is made, or old answers again, or all came to nothing.
func (t *tunnel) freshWays(ctx context.Context, ln *lane, cs *clientSession, old *way, began time.Time, asked bool) error {
	if !old.ownPorts {
		return t.freshWay(ctx, ln, cs, old, began, asked)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ended, under := make(chan error, freshMost), 0
	begin := func() {
		under++
		go func() { ended <- t.freshWay(ctx, ln, cs, old, began, asked) }()
	}
	begin()
	next := time.NewTicker(freshBeside)
	defer next.Stop()
	for made := 1; ; {
		select {
		case err := <-ended:
			if under--; err == nil || errors.Is(err, errAnswersAgain) || under == 0 {
				return err
			}
		case <-next.C:
			if made < freshMost {
				made++
				begin()
			}
		}
	}
}

// errAnswersAgain is why a connection is not made in place of one that went
// silent: that one answers.
var errAnswersAgain = errors.New("session: the way answers again")

// freshIn is how long one made in place of old may take.
func (t *tunnel) freshIn(cs *clientSession, old *way) time.Duration {
	return min(max(freshWithin[0], 8*cs.d.rttOf(old)), freshWithin[1])
}

// freshWay makes a new connection for the lane's way, joins it to cs in
// place of old, and gives old up: what it had under way goes again on the
// new one. Not asked, it gives up on that once old answers after began.
func (t *tunnel) freshWay(ctx context.Context, ln *lane, cs *clientSession, old *way, began time.Time, asked bool) error {
	ctx, cancel := context.WithTimeout(ctx, t.freshIn(cs, old))
	defer cancel()
	var answers atomic.Bool
	go func() {
		tick := time.NewTicker(50 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !asked && cs.d.heardSince(old, began) {
					answers.Store(true)
					cancel()
				}
			}
		}
	}()
	l, err := t.connect(ctx, toReplace)
	if answers.Load() {
		if err == nil {
			l.close()
		}
		return errAnswersAgain
	}
	if err != nil {
		return err
	}
	if !l.resume {
		l.close()
		return errors.New("the server no longer keeps sessions that can move")
	}
	over := context.AfterFunc(ctx, func() { l.raw.SetDeadline(time.Now()) })
	// In the place of the one that carries the session only where that is the
	// one that is made anew: asked, for it answers nothing but its own small
	// words, or where none answers (joinAs). Another way of the session may
	// carry it already, which the server would leave for this one.
	own, err := t.joinAs(ln, cs, l, asked)
	if !over() && err == nil {
		// Called off as it was joined: its deadline may be past.
		cs.d.leave(own)
		err = context.Cause(ctx)
	}
	if errors.Is(err, errGone) {
		// It let the session go meanwhile, as where the device slept for minutes: there is
		// nothing for a connection to come to, and the next stream begins another.
		l.close()
		t.log.Info("the server no longer has the session; it ends", "lane", ln.n, "err", err)
		cs.close()
		return nil
	}
	if err != nil {
		if answers.Load() {
			return errAnswersAgain
		}
		return err
	}
	if answers.Load() {
		cs.d.leave(own)
		return errAnswersAgain
	}
	t.mu.Lock()
	if ln.cs != cs || t.closed || ln.own != old {
		t.mu.Unlock()
		cs.d.leave(own)
		return nil
	}
	oldAddr := ln.addr
	ln.own, ln.addr = own, addrOf(l)
	t.heldLocked(ln, cs, own)
	t.mu.Unlock()
	cs.d.tookPlace(own, old)
	if !asked && cs.d.sleptOn(old) == 0 {
		// Where the network stops each after so long it does so to the new one too, before
		// it is known whether it stopped this one (judge).
		lived, _, _, _ := cs.d.state(old)
		t.learned().Suspect(old.began, cs.d.idleBefore(old), lived)
	}
	t.log.Info("the connection made beside it answers, and carries the session", "after", roundTime(time.Since(began)), "connection", connectionOf(ln.n, t.lanesWanted()))
	t.tell(transport.WayNews{Addr: addrOf(l), Lane: ln.n})
	go t.judge(ln, cs, old, oldAddr, began, asked)
	return nil
}

// judgeMost bounds how long a way that went silent has to answer once the
// connection made in its place does (judge).
const judgeMost = 10 * time.Second

// judge tells whether old, in whose place another connection was taken, was
// stopped by the network or silent with the whole line, and lets it go. As a
// stall ends a new connection may be the first to answer: what was sent on
// an old one is sent again less and less often, and comes through within as
// long again as it was silent. Where a word comes on old by then, nothing is
// counted; nor where the machine slept since the last did (durable.slept): the
// network, or the far end, may have let old go for that. Asked, the engine found
// what is asked through it to get no answer, though it may say its own small words:
// the engine tells whether the new one answers that (Fresh), and nothing is told of
// old here; or old is no more, the machine having slept (choked).
func (t *tunnel) judge(ln *lane, cs *clientSession, old *way, addr netip.Addr, began time.Time, asked bool) {
	if asked {
		if cs.d.lapseOf(old) > 0 {
			t.tellLeft(cs, old, addr, ln.n)
		}
		old.told.Store(true)
		cs.d.leave(old)
		return
	}
	it := &waited{up: make(chan struct{})}
	t.mu.Lock()
	t.waitedFor = append(t.waitedFor, it)
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		t.waitedFor = slices.DeleteFunc(t.waitedFor, func(o *waited) bool { return o == it })
	}()
	wait := min(max(time.Since(began)+clientDurable.chokeAfter, time.Second), judgeMost)
	upTo := time.NewTimer(wait)
	defer upTo.Stop()
	over := false
	for !over {
		if cs.d.heardSince(old, began) {
			t.log.Info("the connection before answers too: the line had stalled; nothing is counted", "connection", connectionOf(ln.n, t.lanesWanted()))
			t.learned().Pardon(old.began)
			t.tellLeft(cs, old, addr, ln.n)
			cs.d.retire(old)
			return
		}
		select {
		case <-time.After(50 * time.Millisecond):
		case <-upTo.C:
			over = true
		case <-it.up:
			over = true
		case <-t.done:
			cs.d.leave(old)
			return
		}
	}
	if !cs.d.carries(old) {
		return // lost meanwhile, and told so
	}
	if slept := cs.d.sleptOn(old); slept > 0 {
		t.log.Info("nothing came on the connection before since the device slept: nothing is counted", "slept", roundTime(slept), "connection", connectionOf(ln.n, t.lanesWanted()))
		t.tellLeft(cs, old, addr, ln.n)
		cs.d.leave(old)
		return
	}
	lived, carried, got, count := cs.d.state(old)
	idle := cs.d.idleBefore(old)
	t.mu.Lock()
	if lived >= YoungFor {
		ln.young = 0
	} else {
		ln.young++
	}
	t.mu.Unlock()
	cs.d.leave(old)
	t.log.Info("the network stopped the connection before, not the line", append(countAttrs(count), "lived", roundTime(lived), "connection", connectionOf(ln.n, t.lanesWanted()))...)
	t.tell(transport.WayNews{Lost: true, Addr: addr, Shown: old.shown, Lane: ln.n, Lived: lived, Carried: carried, Received: got, Err: errSilent, Counted: true, Choked: true, Told: old.told.Load(), Made: old.began, Count: count, Idle: idle, Short: old.shorts()})
}

// countAttrs are what a log says of what went and came on a connection.
func countAttrs(c wire.Count) []any {
	if c == (wire.Count{}) {
		return nil
	}
	return []any{"packets up", c.PacketsUp, "packets down", c.PacketsDown, "KB up", (c.BytesUp + 512) >> 10, "KB down", (c.BytesDown + 512) >> 10}
}

// Fresh implements transport.Freshener.
func (t *tunnel) Fresh() bool {
	t.mu.Lock()
	ln := t.lane0()
	cs, own := ln.cs, ln.own
	t.mu.Unlock()
	if t.last || cs == nil || cs.d == nil || cs.dead() || own == nil || !cs.d.carries(own) || t.quiet.Load() || ln.freshening.Load() {
		return false
	}
	go t.choked(ln, cs, own, true)
	return true
}

// Proof implements transport.Prover: of the stage's own way in its first
// lane.
func (t *tunnel) Proof() (transport.Proof, bool) {
	t.mu.Lock()
	ln := t.lane0()
	cs, own := ln.cs, ln.own
	t.mu.Unlock()
	if cs == nil || cs.d == nil || own == nil {
		return transport.Proof{}, false
	}
	return cs.d.proof(own)
}

// Shown implements transport.Shows.
func (t *tunnel) Shown() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	if own := t.lane0().own; own != nil {
		return own.shown
	}
	return ""
}

// outgrownRetry is how long after a connection could not be made in the
// place of one that was outgrown it is tried again, the first time.
const outgrownRetry = time.Second

// outgrows waits for the link own runs over, l's, to have no room any more
// for the packets the server sends on it (transport.Outgrower), and then
// makes another connection, whose packets are sized anew, in its place: a
// way over DNS whose resolvers stopped letting its record type through
// carries nothing but what is small, for as long as it is kept.
func (t *tunnel) outgrows(ln *lane, cs *clientSession, own *way, l *leg) {
	if l.outgrown == nil || cs.d == nil || own == nil {
		return
	}
	go func() {
		select {
		case <-l.outgrown:
		case <-own.done:
			return
		case <-t.done:
			return
		}
		for wait := outgrownRetry; ; wait = min(2*wait, 8*time.Second) {
			t.mu.Lock()
			mine := ln.cs == cs && ln.own == own && !t.closed
			t.mu.Unlock()
			if !mine || cs.dead() || !cs.d.carries(own) {
				return // left, or lost, and being made again
			}
			err := t.replaceWay(ln, cs, own)
			if err == nil {
				return
			}
			t.log.Info("another connection could not be made in the place of the one that has no room any more; tried again", "in", wait, "err", err)
			select {
			case <-time.After(wait):
			case <-own.done:
				return
			case <-t.done:
				return
			}
		}
	}()
}

// replaceWay makes a new connection over the lane's way, joins it to cs,
// and gives old up at once: what old had under way goes again on the new
// one, for it would not arrive.
func (t *tunnel) replaceWay(ln *lane, cs *clientSession, old *way) error {
	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	defer cancel()
	go func() {
		select {
		case <-t.done:
			cancel()
		case <-old.done:
			cancel()
		case <-ctx.Done():
		}
	}()
	l, err := t.connect(ctx, toReplace)
	if err != nil {
		return err
	}
	if !l.resume {
		l.close()
		return errors.New("the server no longer keeps sessions that can move")
	}
	own, err := t.join(ln, cs, l)
	if err != nil {
		if errors.Is(err, errGone) {
			l.close()
		}
		return err
	}
	t.mu.Lock()
	if ln.cs != cs || t.closed || ln.own != old {
		t.mu.Unlock()
		cs.d.leave(own)
		return nil
	}
	ln.own, ln.addr = own, addrOf(l)
	t.heldLocked(ln, cs, own)
	t.outgrows(ln, cs, own, l)
	t.mu.Unlock()
	cs.d.leave(old)
	t.log.Info("another connection, its packets sized for what the resolvers carry now, took the place of the one before", "connection", connectionOf(ln.n, t.lanesWanted()))
	return nil
}

// heldLocked tells the engine, once own has carried the lane's session
// and answered for t.heldAfter, that the way held (transport.Env.HeldAfter).
// Under t.mu.
func (t *tunnel) heldLocked(ln *lane, cs *clientSession, own *way) {
	ln.look()
	if t.heldAfter <= 0 || t.ways == nil || t.last || own == nil || cs.d == nil {
		return
	}
	time.AfterFunc(t.heldAfter, func() {
		t.mu.Lock()
		mine := ln.cs == cs && ln.own == own && !t.closed
		addr := ln.addr
		t.mu.Unlock()
		if mine && cs.d.holding(own) && !own.told.Swap(true) {
			lived, carried, got, count := cs.d.state(own)
			t.tell(transport.WayNews{Held: true, Made: own.began, Addr: addr, Shown: own.shown, Lane: ln.n, Lived: lived, Carried: carried, Received: got, Count: count, Short: own.shorts()})
		}
	})
}

// Quiet implements transport.Quieter: on, the engine is leaving the stage,
// or trying a way beside it, and it makes its ways again no more, opens no
// more connections beside the first, and renews none; what it has goes on
// until it is closed. Off, it does again, its first lane's way made again
// at once if it was lost meanwhile, and another made beside it if it is
// silent.
func (t *tunnel) Quiet(on bool) {
	if t.quiet.Swap(on) == on || on {
		return
	}
	t.mu.Lock()
	ln := t.lane0()
	cs, own := ln.cs, ln.own
	t.mu.Unlock()
	switch {
	case cs == nil || cs.d == nil || cs.dead():
	case own == nil || !cs.d.carries(own):
		go t.restore(ln, cs)
	case !t.last && cs.d.isChoked(own):
		go t.choked(ln, cs, own, false)
	}
}

// SetLanes implements transport.Laned: n connections to the server from
// now on, if more than are asked for (transport.Env.Lanes); the new ones
// are opened beside the first, once it has a session that can move.
func (t *tunnel) SetLanes(n int) {
	n = min(max(n, 1), MaxLanes)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.last || n <= t.lanesWanted() {
		return
	}
	t.wantLanes.Store(int32(n))
	if cs := t.lane0().cs; cs == nil || cs.dead() || cs.d == nil {
		return // the lanes come with the first lane's session (took)
	}
	for k := len(t.lanes); k < n; k++ {
		t.lanes = append(t.lanes, newLane(k))
	}
	t.startLanesLocked()
}

// Silence implements transport.Hearing: how long every way of the first
// lane's session has owed an answer and had none.
func (t *tunnel) Silence() time.Duration {
	t.mu.Lock()
	cs := t.lane0().cs
	t.mu.Unlock()
	if cs == nil || cs.d == nil || cs.dead() {
		return 0
	}
	return cs.d.silence()
}

// Heard implements transport.Hearing: when a word last came on any way of
// the first lane's session.
func (t *tunnel) Heard() time.Time {
	t.mu.Lock()
	cs := t.lane0().cs
	t.mu.Unlock()
	if cs == nil || cs.d == nil || cs.dead() {
		return time.Time{}
	}
	return cs.d.lastHeard()
}

// Own implements transport.Hearing: the stage's own way in the first
// lane's session.
func (t *tunnel) Own() (transport.OwnWay, bool) {
	t.mu.Lock()
	ln := t.lane0()
	cs, own, addr := ln.cs, ln.own, ln.addr
	t.mu.Unlock()
	if cs == nil || cs.d == nil || own == nil {
		return transport.OwnWay{}, false
	}
	o, ok := cs.d.wayState(own)
	if ok {
		o.Addr = addr
		o.Count, _ = own.meter.Count()
	}
	return o, ok
}

// Taken implements transport.Taker: of the sessions in all lanes.
func (t *tunnel) Taken() (n uint64) {
	t.mu.Lock()
	var ds []*durable
	for _, ln := range t.lanes {
		if ln.cs != nil && ln.cs.d != nil {
			ds = append(ds, ln.cs.d)
		}
	}
	t.mu.Unlock()
	for _, d := range ds {
		n += d.taken()
	}
	return n
}

// Moving implements transport.Mover: of the stage's own way in its first lane.
func (t *tunnel) Moving() bool {
	t.mu.Lock()
	ln := t.lane0()
	cs, own := ln.cs, ln.own
	t.mu.Unlock()
	return cs != nil && cs.d != nil && own != nil && cs.d.moving(own)
}

// Inherit implements transport.Inheritor: the engine chose this stage's
// chain, so the sessions it shares are kept for a while when the last
// stage lets them go, for the chain that takes over.
func (t *tunnel) Inherit(context.Context) {
	t.mu.Lock()
	t.serving = true
	var shs []*shared
	for _, ln := range t.lanes {
		if ln.sh != nil {
			shs = append(shs, ln.sh)
		}
	}
	t.mu.Unlock()
	for _, sh := range shs {
		sh.mu.Lock()
		sh.serving = true
		sh.mu.Unlock()
	}
}

// discard forgets the lane's session cs, which failed to open a stream.
func (t *tunnel) discard(ln *lane, cs *clientSession) {
	t.mu.Lock()
	if ln.cs != cs {
		t.mu.Unlock()
		return
	}
	sh := ln.sh
	ln.cs, ln.own, ln.sh = nil, nil, nil
	t.mu.Unlock()
	if sh != nil {
		release(sh)
	}
	go cs.close() // the next does not wait for it
}
