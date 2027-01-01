// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/short"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// A way that is made of short connections (noise.Short).
//
// Where the network stops each connection over TCP after few packets, and no other way
// carries, what is one connection of a way's becomes many: a stream that goes over them one
// after another and a few side by side, each with a share that is used up before the
// network stops it (package short). To the session it is one way as any: it is joined to
// it, answers its pings, is let go for another and lost as any is. The client makes the
// connections, each as the way's one is made, in the form that got through; and the server
// takes each for one of the stream its first frame names.

const (
	// shortPart is how much of what the network lets a connection carry its share is,
	// with what making it takes.
	shortPart = 2.0 / 3
	// xhttpPart is that of XHTTP's, of whose packets more go beside what it carries.
	xhttpPart = 1.0 / 2
	// The parts leave packets to spare: where a share would be less than shortGood, so many
	// times as much is used, shortSpare, up to that (left).
	shortSpare = 9.0 / 8
	shortGood  = 8 << 10
	// shortFits is with how much left in all the least share is taken (left).
	shortFits = short.Least * 6 / 5
	// shortSetup is how many packets making a connection takes, where the system does not
	// say. Of these certified are left out by one that goes on with an earlier one's TLS
	// session, the certificate and what says that it came; and inside by one that says with
	// the request that opens it what the others say after it (noise.Early).
	shortSetup = 20
	certified  = 3
	inside     = 5
	// Where it does say, the next takes fewerNext fewer than one that did without either
	// (leg.dear), for each, until one tells: the rest of those are answers, some of which
	// were spared already (sockmark.Sparing).
	fewerNext = 2
	// answered is how many come till a request is answered: it itself, that it came, and the
	// response.
	answered = 3
	// portsFor is for how long a port a connection was made from counts as used
	// (usedLocked).
	portsFor = 5 * time.Minute
	// A connection that could not be made is tried again after shortRetry, twice as long
	// each time in a row, shortRetryMost at the most.
	shortRetry     = 250 * time.Millisecond
	shortRetryMost = 5 * time.Second
	// barrenMost: after so many in a row that were let go at once they are as ones that
	// could not be made.
	barrenMost = 6
	// Whether what is left for one's share is worth it goes by the fewest packets that
	// making one of the last took: one may have taken a few more by chance, one in
	// setupPart, and up to setupMore, while there were fewer than setupsMany (setupLeast).
	setupsMany = 8
	setupPart  = 6
	setupMore  = 3
	// One that takes slowTimes as long to be made as they lately did, and slowLeast at the
	// least, is waited for no longer before another is begun: it goes over a port, it may
	// be, of one that the network stopped, and stops too. It is given up after giveUpTimes
	// as long, and giveUpLeast at the least, or giveUpTight where there is room for few
	// (tight); and there are dialsMost under way at the most.
	slowTimes   = 3
	slowLeast   = time.Second
	giveUpTimes = 10
	giveUpLeast = 4 * time.Second
	giveUpTight = 2500 * time.Millisecond
	dialsMost   = 2 * short.Most
)

// bundle is the client's end of the connections of one way.
type bundle struct {
	t     *tunnel
	lim   *limits.Limits
	st    *short.Stream
	id    [short.IDSize]byte
	meter *wire.Meter // of all of them
	pokes chan struct{}

	mu      sync.Mutex
	n       uint32        // the last one's number
	dials   []time.Time   // when those being made were begun, the first the longest ago
	made    time.Time     // when the last was made
	over    bool          // no more are made: what is left for each is not worth it
	takes   time.Duration // how long making one takes
	failed  int           // in a row
	barren  int           // how many in a row were let go at once (watch)
	packets int           // after how many the network stops one, as last known
	first   *leg          // the first of them
	rtt     time.Duration // how long a word takes there and back, as last known
	share   int
	// early: the server takes the hello with the request that opens a connection; and
	// notEarly is how many in a row it did not take it of all the same.
	early    bool
	notEarly int
	// smalls are those being made that begin with the smaller hello (smallLocked).
	smalls []*shortDial
	// tickets are how many went on with an earlier one's TLS session, and begun, how many
	// connections over TCP were begun for all of them.
	tickets, begun int
	// ports are the device's own ports they were made from, each with the address it went
	// to: of the last portsFor at the most, since portsAt, and of as long before.
	ports   [2]map[netip.AddrPort]struct{}
	portsAt time.Time
}

// connect makes a way's connection to the server: one, or, where it was learned that the
// network stops each after few packets and nothing else carries, many short ones.
func (t *tunnel) connect(ctx context.Context, what place) (*leg, error) {
	l, err := t.connectOne(ctx, what)
	if err != nil {
		return nil, err
	}
	// (Of a server of before, till it is brought up to date.)
	t.noShorts.Store(!l.shorts)
	lim := t.learned()
	setup, next := setupOf(l), t.nextOf(l)
	t.nextTakes.Store(int64(next))
	lim.Made(setup, next)
	if packets, on := t.overShort(lim); on {
		if many := t.ofShort(l, lim, packets); many != l {
			return many, nil
		}
	}
	sockmark.SpareNoMore(l.meter)
	return l, nil
}

// overShort reports whether the session is to go over short connections, and after how
// many packets the network stops one.
func (t *tunnel) overShort(lim *limits.Limits) (packets int, on bool) {
	if t.whole || t.beside.Load() || t.noShorts.Load() {
		return 0, false
	}
	return lim.Short()
}

// InUse implements transport.User.
func (t *tunnel) InUse() {
	t.mu.Lock()
	lanes := slices.Clone(t.lanes)
	var own []func()
	for _, ln := range lanes {
		if cs, w := ln.cs, ln.own; cs != nil && w != nil {
			own = append(own, func() { cs.d.inUse(w) })
		}
	}
	t.mu.Unlock()
	for _, inUse := range own {
		inUse()
	}
	if !t.beside.Swap(false) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, ln := range t.lanes {
		ln.look()
	}
}

// TakesShorts reports whether the server takes short connections, as far as is known.
func (t *tunnel) TakesShorts() bool { return !t.noShorts.Load() }

// ShortShare is how much each short connection of the way would carry where the network
// stops one after packets, by how many making its connection took; 0, that so little is not
// worth it, or that the server takes none.
func (t *tunnel) ShortShare(packets int) int {
	lim := t.learned()
	share := t.left(lim, packets, t.setupLeast(lim))
	if t.noShorts.Load() || share < short.Least {
		return 0
	}
	return share
}

// ofShort is the way's connection whose first short one is l; l itself, where what is left
// for each is not worth it.
func (t *tunnel) ofShort(l *leg, lim *limits.Limits, packets int) *leg {
	b := &bundle{t: t, lim: lim, meter: &wire.Meter{}, pokes: make(chan struct{}, 1), packets: packets, first: l, rtt: tookOf(l), early: l.early && t.asks}
	if t.left(lim, packets, t.setupLeast(lim)) < short.Least {
		lim.NotWorth()
		return l
	}
	rand.Read(b.id[:])
	b.st = short.New(short.Config{Log: t.log, Client: true, RTT: b.rtt, Changed: b.poke, Most: t.seats.Allow, Tight: func() bool { return tight(t.seats.Most()) }})
	b.begun = l.meter.Begun()
	b.add(l, b.next().hello)
	go b.keep()
	return &leg{conn: b.st, raw: bundledRaw{l.raw, b.st}, close: b.close, resume: true, leaves: l.leaves, fills: l.fills, shorts: true, begun: l.begun,
		short: b, rtt: tookOf(l), meter: b.meter, news: b.st.Heard, shown: l.shown}
}

// tight reports whether most connections, which the server lets a device have over the way,
// are so few that short ones are to be let go as soon as they are done.
func tight(most int) bool { return most > 0 && most < 2*short.Most }

// tookOf is how long a word takes to the server and back over l, as its handshake did.
func tookOf(l *leg) time.Duration {
	if c, ok := l.conn.(*noise.Conn); ok {
		return c.Took()
	}
	return 0
}

// setupOf is how many packets making l took. What the way carries comes right behind the
// answer to a request that said what l is, on a fast line all of it before the answer is
// read: then it is as many as had gone through as the request went, and answered.
func setupOf(l *leg) int {
	c, ok := l.meter.Count()
	switch {
	case !ok || c.Passed <= 0:
		n := shortSetup
		if l.ticket {
			n -= certified
		}
		if l.said {
			n -= inside
		}
		return n
	case l.asked > 0:
		return min(c.Passed, l.asked+answered)
	}
	return c.Passed
}

// worthLocked reports whether what is left for one's share is worth it, where the network
// stops one after packets; where it is not, no more are made. Under mu.
func (b *bundle) worthLocked(packets int) bool {
	b.over = b.over || b.t.left(b.lim, packets, b.t.setupLeast(b.lim)) < short.Least
	return !b.over
}

// nextOf is how many packets making the next connection after l is to take: fewer, where it
// goes on with what l was given.
func (t *tunnel) nextOf(l *leg) int {
	n, of, says := setupOf(l), fewerNext, fewerNext
	if c, ok := l.meter.Count(); !ok || c.Passed <= 0 {
		of, says = certified, inside
	}
	if l.dear {
		n -= of
	}
	if l.early && t.asks && !l.said {
		n -= says
	}
	return n
}

// setupNext is how many packets making the next short connection takes: as those did that
// were made lately, or by what the last connection took.
func (t *tunnel) setupNext(lim *limits.Limits) int {
	if mid, _, _ := lim.Setup(); mid > 0 {
		return mid
	}
	return cmp.Or(int(t.nextTakes.Load()), shortSetup)
}

// setupLeast is how many making it may take: as few as the least of those did, or a few less
// where there were not many.
func (t *tunnel) setupLeast(lim *limits.Limits) int {
	_, n, known := lim.Setup()
	if known >= setupsMany {
		return n
	}
	if n = cmp.Or(n, int(t.nextTakes.Load())); n == 0 {
		n = shortSetup
	}
	return n - min(n/setupPart, setupMore)
}

// left is what is left for a connection's share where the network stops one after packets
// and making it took setup. Where short ones are found to be stopped too nothing is to
// spare: the network goes by something else, it may be. But as much as is worth a connection
// is taken where that fits, though it leaves less unused than otherwise: one connection
// carries next to nothing there.
func (t *tunnel) left(lim *limits.Limits, packets, setup int) int {
	part := cmp.Or(t.part, shortPart)
	share := short.Share(packets, setup, part)
	if share < shortGood && !lim.ShortStopped() {
		share = max(share, min(short.Share(packets, setup, part*shortSpare), shortGood))
	}
	if share < short.Least && short.Share(packets, setup, 1) >= shortFits {
		return short.Least
	}
	return share
}

// next is the next connection, to be made now: its number, and its share, by what making one
// takes.
func (b *bundle) next() *shortDial {
	b.mu.Lock()
	defer b.mu.Unlock()
	if packets, on := b.lim.Short(); on {
		b.packets = packets
	}
	b.n++
	b.share = max(b.t.left(b.lim, b.packets, b.t.setupNext(b.lim)), short.Least)
	return &shortDial{hello: short.Hello{ID: b.id, N: b.n, Share: uint32(b.share), RTT: b.rtt}, early: b.early, at: time.Now()}
}

// slowLocked is how long one is waited for before it is thought to hang. Under mu.
func (b *bundle) slowLocked() time.Duration { return max(slowTimes*b.takes, slowLeast) }

// smallLocked reports whether one begun now begins with the smaller hello: not while another
// that did hangs, as it may have no answer for that. Under mu.
func (b *bundle) smallLocked(now time.Time) bool {
	slow := b.slowLocked()
	return b.lim.SmallHello(b.packets) && !slices.ContainsFunc(b.smalls, func(d *shortDial) bool { return d.unanswered(now) >= slow })
}

// add has the stream go over l too, whose hello is h: that is said on it now, if it was not
// as it was made. What it is to carry then goes by what making it took.
func (b *bundle) add(l *leg, h short.Hello) {
	setup := setupOf(l)
	if l != b.first {
		b.lim.Made(setup, b.t.nextOf(l))
	}
	b.mu.Lock()
	if packets, on := b.lim.Short(); on {
		b.packets = packets
	}
	b.rtt = cmp.Or(tookOf(l), b.rtt)
	if l.ticket {
		b.tickets++
	}
	if !b.worthLocked(b.packets) {
		b.mu.Unlock()
		b.lim.NoShort()
		l.close()
		return
	}
	again := b.usedLocked(l, time.Now())
	if !l.said {
		h.Share, h.RTT = uint32(max(b.t.left(b.lim, b.packets, setup), short.Least)), b.rtt
	}
	b.mu.Unlock()
	b.meter.Adopt(l.meter)
	c := &bundled{l, b}
	if !l.said {
		if err := writeFrame(c, frameShort, h.Append(nil)); err != nil {
			c.Close()
			return
		}
	}
	sc, err := b.st.Add(c, h, l.meter)
	if err != nil {
		return // the stream is over, and it is closed
	}
	go b.watch(sc, again)
	if st := b.stats(); st.Made%shortSays == 0 {
		b.t.log.Debug("short connections so far", shortAttrs(&st)...)
	}
}

// shortSays is after how many connections the log says how they fared so far.
const shortSays = 50

// shortAttrs is what the log says of a way of short connections; nothing, of another.
func shortAttrs(s *transport.ShortWay) []any {
	if s == nil {
		return nil
	}
	return []any{"short connections", s.Made, "late", s.Late, "stopped", s.Stopped, "stopped after packets", s.Packets, "making one takes", s.Setup, "share", s.Share, "with a ticket", s.Tickets, "TCP begun", s.Begun}
}

// usedLocked reports whether another of b's connections was made from l's port to the same
// address a while ago, twice portsFor at the most. Under mu.
func (b *bundle) usedLocked(l *leg, now time.Time) bool {
	at := l.raw
	if l.under != nil {
		at = l.under
	}
	if at == nil {
		return false
	}
	local, ok := at.LocalAddr().(*net.TCPAddr)
	remote, known := at.RemoteAddr().(*net.TCPAddr)
	if !ok || !known || local.Port == 0 {
		return false
	}
	if b.ports[0] == nil || now.Sub(b.portsAt) >= portsFor {
		b.ports[1], b.ports[0], b.portsAt = b.ports[0], map[netip.AddrPort]struct{}{}, now
	}
	key := netip.AddrPortFrom(remote.AddrPort().Addr().Unmap(), uint16(local.Port))
	_, used := b.ports[0][key]
	if !used {
		_, used = b.ports[1][key]
	}
	b.ports[0][key] = struct{}{}
	return used
}

// watch waits for c to be over, and learns of how it ended. Where the far end lets one
// after another go before anything came on them, the next are made one at a time, and later
// and later. Again, that its port was used before (usedLocked): that the network stopped it
// says nothing then, as it may have counted on from where that one was done.
func (b *bundle) watch(c *short.Conn, again bool) {
	<-c.Done()
	barren := c.Barren()
	n, stopped := c.Over()
	b.mu.Lock()
	packets := n.Passed
	if packets == 0 {
		packets = b.t.setupNext(b.lim) + c.Came()/short.Packet
	}
	switch {
	case !barren:
		b.barren = 0
	case b.barren < barrenMost:
		b.barren++
	default:
		b.failed = max(b.failed, 1) + 1
	}
	b.mu.Unlock()
	if stopped {
		b.t.log.Debug("the network stopped a short connection before all of its share came", "after packets", packets, "lived", roundTime(c.Lived()), "port used before", again)
	}
	if barren || stopped && again {
		return // it says nothing of the network
	}
	b.lim.ShortOver(packets, stopped)
	if few, on := b.lim.Short(); stopped && on {
		b.mu.Lock()
		was := b.over
		over := !b.worthLocked(few) && !was
		b.mu.Unlock()
		if over {
			b.lim.NoShort()
		}
	}
}

// bundled is one of the connections.
type bundled struct {
	l *leg
	b *bundle
}

func (c *bundled) Read(p []byte) (int, error)  { return c.l.conn.Read(p) }
func (c *bundled) Write(p []byte) (int, error) { return c.l.conn.Write(p) }

// Close ends the connection with one packet: all that went on it is known to have come, or
// goes again on another.
func (c *bundled) Close() error {
	c.b.meter.Leave(c.l.meter)
	c.l.meter.Abort()
	c.l.close()
	return nil
}

func (b *bundle) poke() {
	select {
	case b.pokes <- struct{}{}:
	default:
	}
}

// keep makes connections as they are needed, until the stream is over.
func (b *bundle) keep() {
	slow := time.NewTimer(time.Hour)
	defer slow.Stop()
	for {
		b.mu.Lock()
		takes := b.takes
		b.mu.Unlock()
		want, ready, most := b.st.Need(takes)
		room, changed := b.t.seats.Room(0) // of those being made it knows
		now := time.Now()
		b.mu.Lock()
		soon := b.slowLocked()
		making, look := 0, time.Hour
		for _, began := range b.dials {
			if left := soon - now.Sub(began); left > 0 {
				making++
				look = min(look, left)
			}
		}
		more := min(min(want-ready, most)-making, room, dialsMost-len(b.dials))
		if b.failed > 0 {
			more = min(more, 1-making) // one at a time, until one is made again
		}
		if b.over {
			more = 0
		}
		if more > 0 {
			at := now
			if n := b.failed; n > 0 {
				at = now.Add(min(shortRetry<<min(n-1, 6), shortRetryMost))
			}
			for range more {
				b.dials = append(b.dials, at)
				go b.dial(at)
			}
			look = min(look, at.Add(soon).Sub(now))
		}
		b.mu.Unlock()
		if room > 0 {
			changed = nil // it is not for that that there are no more
		}
		slow.Reset(look)
		select {
		case <-b.pokes:
		case <-changed:
		case <-slow.C:
		case <-b.st.Done():
			b.meter.Cut()
			return
		}
	}
}

// dial makes one connection more, begun at at.
func (b *bundle) dial(at time.Time) {
	least := giveUpLeast
	if tight(b.t.seats.Most()) {
		least = giveUpTight
	}
	b.mu.Lock()
	most := min(max(giveUpTimes*b.takes, least), handshakeTimeout)
	b.mu.Unlock()
	ctx, cancel := context.WithDeadline(context.Background(), at.Add(most))
	defer cancel()
	go func() {
		select {
		case <-b.st.Done():
			cancel()
		case <-ctx.Done():
		}
	}()
	select {
	case <-time.After(time.Until(at)):
	case <-ctx.Done():
	}
	d := b.next()
	told, steps := phase.Branch(ctx)
	d.steps = steps
	b.mu.Lock()
	if d.small = b.smallLocked(d.at); d.small {
		b.smalls = append(b.smalls, d)
	}
	b.mu.Unlock()
	l, err := b.t.connectOne(asShort(told, d), toReplace)
	if d.small {
		// That it has no answer says nothing where nothing else came after it went either, or
		// the way is over.
		if answered := d.steps.Done(phase.Answer); answered || d.steps.Done(phase.Connect) && !errors.Is(ctx.Err(), context.Canceled) && b.st.Heard().After(d.connected()) {
			b.lim.SmallHelloDid(d.at, answered)
		}
		b.mu.Lock()
		if i := slices.Index(b.smalls, d); i >= 0 {
			b.smalls = slices.Delete(b.smalls, i, i+1)
		}
		b.mu.Unlock()
	}
	if err == nil && !l.shorts {
		l.close()
		err = errors.New("the server takes no short connections any more")
	}
	b.mu.Lock()
	if i := slices.Index(b.dials, at); i >= 0 {
		b.dials = slices.Delete(b.dials, i, i+1)
	}
	b.begun += int(d.begun.Load())
	b.earlyLocked(d, l, err)
	if err != nil {
		if b.made.Before(d.at) { // or it was that one alone
			b.failed++
		}
	} else {
		b.made = time.Now()
		if b.barren < barrenMost {
			b.failed = 0
		}
		if took := time.Since(d.at); b.takes == 0 {
			b.takes = took
		} else {
			b.takes = (3*b.takes + took) / 4
		}
	}
	failed := b.failed
	b.mu.Unlock()
	if err == nil {
		b.add(l, d.hello)
	} else if !errors.Is(ctx.Err(), context.Canceled) {
		b.t.log.Debug("a short connection could not be made", "err", err, "took", roundTime(time.Since(d.at)), "in a row", failed)
	}
	b.poke()
}

// earlyMisses is how many connections in a row are made with their hello in the request
// though the server did not have it, before the others are made without.
const earlyMisses = 2

// earlyLocked notes whether the server had d's hello with the request that opened the
// connection, l, or, where that came to nothing after the request was answered, why. Under
// mu.
func (b *bundle) earlyLocked(d *shortDial, l *leg, err error) {
	switch {
	case !d.early:
		b.early = b.early || err == nil && l.early && b.t.asks && b.notEarly == 0
	case err == nil && l.said:
		b.notEarly = 0
	case err == nil || d.unheard.Load():
		// Something on the way leaves it out, or its answer, or the server is one of before.
		if b.notEarly++; b.notEarly >= earlyMisses {
			b.early = false
		}
	}
}

// close ends the way: what was written goes yet, for a moment.
func (b *bundle) close() {
	b.st.Close()
	select {
	case <-b.st.Done():
	case <-time.After(politeMost):
	}
}

// bundledRaw is where the first of them went, with the stream's own deadlines.
type bundledRaw struct {
	net.Conn
	st *short.Stream
}

func (r bundledRaw) SetDeadline(t time.Time) error { return r.st.SetDeadline(t) }

// stats is how the way fares.
func (b *bundle) stats() transport.ShortWay {
	st := b.st.Stats()
	b.mu.Lock()
	defer b.mu.Unlock()
	return transport.ShortWay{Made: st.Made, Late: st.Late, Stopped: st.Stopped, Packets: b.packets, Setup: b.t.setupNext(b.lim), Share: b.share, Tickets: b.tickets, Begun: b.begun}
}

// shorts is how w fares as a way of short connections; nil, of one that is one.
func (w *way) shorts() *transport.ShortWay {
	if w.bundle == nil {
		return nil
	}
	st := w.bundle.stats()
	return &st
}

// What goes on a way that is made of short connections comes, or goes again, by itself
// (package short), and each word on it is some of a connection's share: less is said on it
// than on another, and later.
const (
	// It is pinged after shortPings without a word, and given up after shortDead, at the
	// server's end after as long again: many of them may be silent in their turn.
	shortPings = 25 * time.Second
	shortDead  = 90 * time.Second
	// What was read and had is said after shortAcks, or once it is shortAckStep more: by
	// that the far end knows how quick the way is (flow), and that there is room on it.
	shortAcks    = 150 * time.Millisecond
	shortAckStep = 256 << 10
	// A word is due on it this long after something went; and it is taken for choked once
	// one was due for shortChokes.
	shortSoon   = 2500 * time.Millisecond
	shortChokes = 6 * time.Second
	// shortWindow is how much is under way on it at the most, however quick it is.
	shortWindow = 1 << 20
)

// streamed is a server's end of a way that is made of short connections, as what a session
// runs over.
type streamed struct{ *short.Stream }

func (streamed) Cork(time.Duration) {}

// joinShort takes sec, a short connection, whose first frame said p, for one of the way it
// is of, which it begins where it is the first. It returns when the connection ends, or,
// of the first, when the way does.
func (ss *Sessions) joinShort(ctx context.Context, sec *Secured, cfg ServerConfig, p []byte, handle func(context.Context, net.Conn)) {
	h, err := short.ReadHello(p)
	if err != nil || !sec.shorts {
		sec.Close()
		return
	}
	var name sessionName
	copy(name.user[:], sec.user)
	name.id = h.ID
	ss.mu.Lock()
	st, first := ss.shorts[name], false
	if st == nil && h.N == 1 {
		st, first = short.New(short.Config{Log: cfg.logger(), RTT: h.RTT, Tight: func() bool { return tight(cfg.deviceConns()) }}), true
		ss.shorts[name] = st
	}
	ss.mu.Unlock()
	// The answer goes with the first of the stream's bytes, in one piece.
	sec.conn.Cork(corkFor)
	if st == nil {
		// Of a way that is over here: the client begins another.
		sec.conn.Write(short.AppendWelcome(nil, short.WelcomeGone, 0))
		time.Sleep(2 * corkFor)
		sec.Close()
		return
	}
	sec.conn.Write(short.AppendWelcome(nil, short.WelcomeAdded, sec.mostSaid(cfg)))
	c, err := st.Add(sec.conn, h, nil)
	if err != nil {
		sec.release()
		if first {
			ss.forgetShort(name)
		}
		return
	}
	sec.seat.carries(c)
	if !first {
		// The way runs under the first one's pass.
		sec.release()
		<-c.Done()
		return
	}
	go func() {
		<-c.Done()
		sec.seat.leave() // the way goes on over the others
	}()
	way := &Secured{conn: streamed{st}, pass: sec.pass, user: sec.user, resume: true, leaves: sec.leaves, fills: sec.fills, way: sec.way, short: true}
	sec.pass = nil
	defer ss.forgetShort(name)
	defer st.Close()
	ss.run(ctx, way, cfg, handle)
}

func (ss *Sessions) forgetShort(name sessionName) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	delete(ss.shorts, name)
}
