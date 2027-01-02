// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// line is the network between the two: a router that reads each end's TUN
// device and writes the other's, late, at a rate, losing some, and with a
// filter's rule.
type line struct {
	up, down pipe // from the client; to it
	rule     *rule
	port53   *port53
	nat      *nat
	scanned  *scanned
	// stands, if both are set: of every standsEvery the line carries nothing
	// for standsFor.
	standsEvery, standsFor time.Duration
	// standsAnswers: what has nothing in it comes through then too, as that something was had.
	standsAnswers bool
	began         time.Time
	open          atomic.Bool // the rule holds no more
	// asleep: the client's machine sleeps (sleep.go), and nothing goes or comes.
	asleep atomic.Bool
	// silence is that of a network on which nothing is answered (silent.go).
	silence *silence
	// hops is how many routers there are to the server's end, the filter at the
	// filterAt'th; each takes one off what a packet of the client's may go
	// through, and, says, tells of one that ended there.
	// serverHops is how many there are to the server itself, where that is another
	// place than the CDN's.
	hops, serverHops, filterAt int
	says                       bool
	taken                      *capture     // what comes to the filter, if it is kept
	packets                    atomic.Int64 // that came to it, both ways
	before                     int64        // how many until the user was there

	// synRate, if set, is how many connections over TCP may be begun in a second: the
	// first packets of more are dropped. always is an address that what a packet with
	// something in it is for comes to, however few routers it may go through.
	synRate int
	always  string
	// swaps is how often the filter sees two packets of the client's of one connection
	// that are closer than swapWithin the other way about.
	swaps float64

	mu    sync.Mutex // what is done with the client's packets
	held  map[flowKey]*heldPacket
	syns  []time.Time // of the last second
	begun beginnings
}

const swapWithin = 10 * time.Millisecond

type heldPacket struct {
	b []byte
	t *time.Timer
}

// beginnings are the first packets of connections to the CDN that were to go through a
// few routers alone, as to measure how far it is: how many, and how many at the most
// in a second; and how many were dropped (synRate).
type beginnings struct {
	n, most, dropped int
	at               []time.Time
}

func (b *beginnings) add(now time.Time) {
	b.n++
	b.at = append(b.at, now)
	for now.Sub(b.at[0]) >= time.Second {
		b.at = b.at[1:]
	}
	b.most = max(b.most, len(b.at))
}

// capture is a file of packets, as tcpdump writes and reads them.
type capture struct {
	mu sync.Mutex
	f  *os.File
}

func newCapture(path string) (*capture, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	h := binary.LittleEndian.AppendUint32(nil, 0xa1b2c3d4)
	h = append(h, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	h = binary.LittleEndian.AppendUint32(h, 65535)
	h = binary.LittleEndian.AppendUint32(h, 101) // IP packets, nothing ahead of them
	_, err = f.Write(h)
	return &capture{f: f}, err
}

func (c *capture) take(b []byte, now time.Time) {
	if c == nil {
		return
	}
	h := binary.LittleEndian.AppendUint32(nil, uint32(now.Unix()))
	h = binary.LittleEndian.AppendUint32(h, uint32(now.Nanosecond()/1000))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(b)))
	h = binary.LittleEndian.AppendUint32(h, uint32(len(b)))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.f.Write(append(h, b...))
}

type item struct {
	at time.Time
	b  []byte
}

type pipe struct {
	mu    sync.Mutex
	out   *os.File
	q     chan item
	delay time.Duration
	rate  float64 // bytes a second
	loss  float64
	free  time.Time // when the line has sent what it was given
	bytes atomic.Int64
	// asleep, if not nil, says that nobody takes what comes.
	asleep *atomic.Bool
	// last, if not nil, is done to each packet as it goes.
	last func([]byte)
}

// backlog is how much a line holds back before it drops.
var backlog = 300 * time.Millisecond

func (p *pipe) send(b []byte, now time.Time) {
	if p.last != nil {
		p.last(b)
	}
	if p.loss > 0 && rand.Float64() < p.loss {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.free.Before(now) {
		p.free = now
	}
	if p.free.Sub(now) > backlog {
		return
	}
	if p.rate > 0 {
		p.free = p.free.Add(time.Duration(float64(len(b)) / p.rate * 1e9))
	}
	select {
	case p.q <- item{p.free.Add(p.delay), b}:
	default:
	}
}

// fill has something else use a share of the line, as a big upload beside.
func (p *pipe) fill(share float64) {
	const size = 1400
	every := time.Duration(size / (p.rate * share) * 1e9)
	next := time.Now()
	for {
		next = next.Add(every)
		time.Sleep(time.Until(next))
		p.mu.Lock()
		now := time.Now()
		if p.free.Before(now) {
			p.free = now
		}
		if p.free.Sub(now) <= backlog {
			p.free = p.free.Add(time.Duration(size / p.rate * 1e9))
		}
		p.mu.Unlock()
	}
}

func (p *pipe) run() {
	for it := range p.q {
		if d := time.Until(it.at); d > 0 {
			time.Sleep(d)
		}
		if p.asleep != nil && p.asleep.Load() {
			continue
		}
		p.bytes.Add(int64(len(it.b)))
		p.out.Write(it.b)
	}
}

func (l *line) read(from *os.File, up bool) {
	for {
		b := make([]byte, 2048)
		n, err := from.Read(b)
		if err != nil {
			return
		}
		now := time.Now()
		if l.standsEvery > 0 && now.Sub(l.began)%l.standsEvery > l.standsEvery-l.standsFor && (!l.standsAnswers || !up && carriesMore(b[:n])) {
			continue
		}
		if up && l.asleep.Load() {
			continue
		}
		if !l.silence.passes(b[:n], up, now) || !l.port53.passes(b[:n], up) {
			continue
		}
		if up {
			l.mu.Lock()
			n2 := l.nat
			l.mu.Unlock()
			n2.out(b[:n], now)
			l.scanned.out(b[:n])
		}
		if up && l.swaps > 0 {
			l.swap(b[:n])
			continue
		}
		l.pass(b[:n], up, now)
	}
}

// carriesMore reports whether a packet over TCP has something in it: that it was had comes through a
// line that answers do not.
func carriesMore(b []byte) bool {
	h := int(b[0]&15) * 4
	if len(b) < h+20 || b[0]>>4 != 4 || b[9] != 6 {
		return true
	}
	s, ok := segmentOf(b, h)
	return !ok || len(s.payload) > 0
}

// swap is pass for the client's packets where the filter may see two that are close
// the other way about: each with something in it waits for another of its connection.
func (l *line) swap(b []byte) {
	h := int(b[0]&15) * 4
	s, ok := segmentOf(b, h)
	if len(b) < h+20 || b[9] != 6 || !ok || len(s.payload) == 0 || binary.BigEndian.Uint16(b[h+2:]) != 443 {
		l.pass(b, true, time.Now())
		return
	}
	k := flowKey{6, netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:])), netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), 443)}
	l.mu.Lock()
	first := l.held[k]
	if first != nil && first.t.Stop() {
		delete(l.held, k)
		l.mu.Unlock()
		two := [][]byte{first.b, b}
		if rand.Float64() < l.swaps {
			two[0], two[1] = b, first.b
		}
		for _, b := range two {
			l.pass(b, true, time.Now())
		}
		return
	}
	if l.held == nil {
		l.held = map[flowKey]*heldPacket{}
	}
	one := &heldPacket{b: b}
	one.t = time.AfterFunc(swapWithin, func() {
		l.mu.Lock()
		if l.held[k] == one {
			delete(l.held, k)
		}
		l.mu.Unlock()
		l.pass(b, true, time.Now())
	})
	l.held[k] = one
	l.mu.Unlock()
}

// pass takes a packet to the filter, or what is before it, and on.
func (l *line) pass(b []byte, up bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := &l.down
	if up {
		p = &l.up
	}
	n := len(b)
	hops := l.hops
	if l.serverHops > 0 && n >= 20 && (string(b[16:20]) == string(serverIP) || string(b[16:20]) == string(webIP)) {
		hops = l.serverHops
	}
	far := n >= 20 && b[0]>>4 == 4 && up && hops > 0 && int(b[8]) <= hops
	if up && n >= 40 && b[0]>>4 == 4 && b[9] == 6 {
		h := int(b[0]&15) * 4
		s, ok := segmentOf(b, h)
		if ok && s.flags&0x12 == 2 {
			for len(l.syns) > 0 && now.Sub(l.syns[0]) >= time.Second {
				l.syns = l.syns[1:]
			}
			few := int(b[8]) <= 32 && isCDN(netip.AddrFrom4([4]byte(b[16:20])).String())
			if few {
				l.begun.add(now)
			}
			if l.synRate > 0 && len(l.syns) >= l.synRate {
				l.begun.dropped++
				return
			}
			l.syns = append(l.syns, now)
		}
		if ok && len(s.payload) > 0 && netip.AddrFrom4([4]byte(b[16:20])).String() == l.always {
			far = false
		}
	}
	if !far || int(b[8]) > l.filterAt {
		l.taken.take(b, now)
		l.packets.Add(1)
		back, on, passes := l.rule.passes(b, up, now, l.open.Load())
		for _, p := range back {
			l.down.send(p, now)
		}
		if on != nil {
			l.up.send(on, now)
		}
		if !passes {
			return
		}
	}
	if far {
		if at := int(b[8]) - 1; l.says && at >= 0 {
			l.down.send(tooFar(router(at), b), now)
		}
		return
	}
	if up {
		l.rule.arrives(b)
	} else if !l.nat.in(b, now) {
		return
	}
	p.send(b, now)
}

// rule is what a filter lets through.
type rule struct {
	// kind: "" for all; "count", so many packets of each connection, both
	// ways together; "stun", the same, but for a flow over UDP that begins as
	// a call does, which is let through whole; "dns", that but for one that
	// begins with a DNS query; "begins", for one that does with the packets of begins, and
	// for one whose first are some of them so far; "time", for so long.
	kind   string
	lo, hi int
	// from and to bound how long, for "time".
	from, to time.Duration
	// cutAt is when, for "cut", every connection there is is stopped, and, if
	// cutEvery is set, how often again; cuts, when that was last.
	cutAt, cutEvery time.Duration
	cut             time.Time
	// cutDark is for how long after a cut nothing gets through.
	cutDark time.Duration
	// brings to bringsTo is how many bytes, for "bytes", a connection over TCP to
	// the CDN brings before it is stopped.
	// both: what it takes counts too.
	brings, bringsTo int
	both             bool
	// of is what "count" is for: everything, or "tcp", or TCP to the CDN, "cdn-tcp", or
	// to the server itself, "server-tcp".
	of string
	// dark is what is never answered: "cdn-tcp", "cdn-udp", "server", "server-tcp",
	// "server-udp", or "udp", all of it but DNS; till darkTill, where that is set.
	dark     []string
	darkTill time.Time
	// darkAt is what is never answered from a time on, of the same.
	darkAt map[string]time.Time
	// Of the connections to the CDN over TCP of which one packet shows its name whole, those
	// after the first shownFirst are stopped after shownLo to shownHi packets, whatever the
	// kind; shown is how many there were.
	shownFirst, shownLo, shownHi, shown int
	// h3From and h3To bound for how long a flow of HTTP/3 to the CDN is let be, whatever the
	// kind; and h3Moved is how often, of 1, one that goes on with a connection that was begun
	// over another flow gets no answer at all.
	h3From, h3To time.Duration
	h3Moved      float64
	// pool is what all connections over TCP have together, in packets, both ways: so many, and
	// so many more a second. One that finds nothing left is stopped for good, once poolLeast
	// went on it.
	pool, poolMost, poolRate float64
	poolLeast                int
	poolAt                   time.Time
	// spared are the server's own ports over TCP that nothing of this is for, from
	// spareFrom on, where that is set.
	spared    []uint16
	spareFrom time.Time
	// forget is after how long without a packet of the client's (or, any, of
	// either) a connection is one not seen before.
	forget time.Duration
	any    bool
	// plain has the simple request of before count as a call's beginning too.
	plain  bool
	begins begins
	// inbound is what a packet of the server's on a connection not known, or
	// forgotten, does: "pass", "drop", or "begin" one, which is no call.
	inbound string
	// Of a connection over TCP to port 443: allowed are the names it may show,
	// for kind "name", which has the others carry so many packets and no more;
	// resets those that have it cut, whatever the kind; and own the one that is
	// to come to the CDN, or to the server itself, alone.
	allowed, resets []string
	own             map[string]string // by the address
	// dead is how often, of 1, a flow over UDP that is not DNS's is never answered, from its
	// first packet on, whatever the kind; and deadOnes, how many were not.
	// deadBack: what goes up on one gets to the server all the same.
	dead     float64
	deadBack bool
	// noNew is from when on no connection, nor flow, begins but DNS's: those there are go on.
	noNew    time.Time
	deadOnes int
	// large is how often, of 1, a flow over UDP that is not DNS's loses what the client sends on it in
	// packets of more than largeOver bytes, as they are on the line; largeEach: each such packet by
	// itself, whatever its flow. largeLost counts them, and largeSent, all that were so large.
	large                float64
	largeOver            int
	largeEach            bool
	largeLost, largeSent int
	// inOrder: a connection is cut whose first packet with something in it is not the
	// first of what it has.
	inOrder bool
	// reads is how much the filter puts together to read a name (names.go), and
	// answers what the client gets where one is cut: "reset", or "page", a page of
	// the filter's own ahead of that.
	reads, answers string
	// unheard is how many per cent of those that are cut get none: it was lost, or, 100, the
	// filter says nothing.
	unheard float64

	seen  sawNames
	came  map[flowKey]*stream // what comes to the CDN
	mu    sync.Mutex
	flows map[flowKey]*flowSeen
	all   []*flowSeen
	calls int
}

type flowKey struct {
	proto          byte
	client, server netip.AddrPort
}

type flowSeen struct {
	flowKey
	began, last, stoppedAt time.Time
	up, down               int
	upBytes, downBytes     int
	most, brings           int
	till                   time.Duration
	white, cut, dead       bool
	small                  bool // rule.large
	hello                  stream
	begun                  int  // how many packets of rule.begins it began with
	began0                 bool // the first packet with something in it was read
	again                  int  // how many connections were made over the port after the first
	quic                   bool // its first packet of QUIC's was read
	showed, shows          bool // a packet of it had the CDN's name whole; and it is one too many (rule.shown)
	noTLS                  bool // and is none of TLS to a filter that goes by it
}

// arrives reads what comes to the server's end, for a decoy among it.
func (r *rule) arrives(b []byte) {
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != 6 {
		return
	}
	h := int(b[0]&15) * 4
	s, ok := segmentOf(b, h)
	if !ok || len(r.own) == 0 || binary.BigEndian.Uint16(b[h+2:]) != 443 {
		return
	}
	k := flowKey{6, netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:])), netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), 443)}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s.flags&2 != 0 {
		if r.came == nil {
			r.came = map[flowKey]*stream{}
		}
		r.came[k] = &stream{isn: s.seq}
	}
	if c := r.came[k]; c != nil && len(s.payload) > 0 && !c.done {
		// An urgent byte is none of its bytes to the CDN's system.
		if s.flags&0x20 != 0 {
			delete(r.came, k)
			return
		}
		if c.add(s.seq, s.payload, false); c.done && c.name != r.own[k.server.Addr().String()] {
			r.seen.arrived++
		}
	}
}

// passes reports whether a packet goes on; back and on, if given, end its
// connection instead, at the client's end and at the server's.
func (r *rule) passes(b []byte, up bool, now time.Time, open bool) (back [][]byte, on []byte, passes bool) {
	if len(b) < 28 || b[0]>>4 != 4 {
		return nil, nil, true
	}
	h := int(b[0]&15) * 4
	proto := b[9]
	if proto != 6 && proto != 17 || len(b) < h+8 {
		return nil, nil, true
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:]))
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[h+2:]))
	k := flowKey{proto, src, dst}
	if !up {
		k = flowKey{proto, dst, src}
	}
	call := proto == 17 && up && isCall(b[h+8:], r.plain)
	if r.kind == "dns" {
		call = proto == 17 && up && isQuery(b[h+8:])
	}
	if r.kind == "begins" {
		call = false // known of a flow, not of a packet
	}
	toCDN := isCDN(k.server.Addr().String())
	r.mu.Lock()
	var darkened []string
	if !open {
		if r.darkTill.IsZero() || now.Before(r.darkTill) {
			darkened = r.dark
		}
		for what, at := range r.darkAt {
			if !now.Before(at) {
				darkened = append(slices.Clip(darkened), what)
			}
		}
	}
	dark := len(darkened) > 0
	spared := proto == 6 && slices.Contains(r.spared, k.server.Port()) && k.server.Addr().String() == serverAddr && !now.Before(r.spareFrom)
	if f := r.flows[k]; f != nil && !f.stoppedAt.IsZero() {
		spared = false // what was stopped before stays so
	}
	r.mu.Unlock()
	if spared {
		return nil, nil, true
	}
	if dark {
		what := "server"
		switch {
		case toCDN && proto == 6:
			what = "cdn-tcp"
		case toCDN:
			what = "cdn-udp"
		}
		if to := k.server.Addr().String(); (toCDN || (to == serverAddr || to == webAddr) && k.server.Port() != 53) && slices.Contains(darkened, what) || slices.Contains(darkened, to) {
			return nil, nil, false
		}
		if to := k.server.Addr().String(); (to == serverAddr || to == webAddr) && k.server.Port() != 53 &&
			(proto == 17 && slices.Contains(darkened, "server-udp") || proto == 6 && slices.Contains(darkened, "server-tcp")) {
			return nil, nil, false
		}
		if proto == 17 && k.server.Port() != 53 && slices.Contains(darkened, "udp") {
			return nil, nil, false
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if call {
		r.calls++
	}
	if r.cutDark > 0 && !r.cut.IsZero() && now.Sub(r.cut) < r.cutDark && !open {
		return nil, nil, false
	}
	f := r.flows[k]
	if f != nil && r.forget > 0 && now.Sub(f.last) >= r.forget {
		f = nil
	}
	if f == nil && !up && r.inbound != "begin" {
		return nil, nil, open || r.kind == "" || r.inbound == "pass"
	}
	if f == nil {
		f = &flowSeen{flowKey: k, began: now, last: now, white: call, most: r.lo}
		if r.hi > r.lo {
			f.most += rand.IntN(r.hi - r.lo + 1)
		}
		f.brings = r.brings + rand.IntN(max(r.bringsTo-r.brings, 0)+1)
		if r.to > 0 {
			f.till = r.from + time.Duration(rand.Int64N(int64(r.to-r.from)+1))
		}
		if proto == 17 && k.server.Port() != 53 && rand.Float64() < r.dead {
			f.dead = true
			r.deadOnes++
		}
		if !r.noNew.IsZero() && !now.Before(r.noNew) && k.server.Port() != 53 {
			f.dead = true
			r.deadOnes++
		}
		f.small = proto == 17 && k.server.Port() != 53 && rand.Float64() < r.large
		r.flows[k] = f
		r.all = append(r.all, f)
	}
	if up || r.any {
		f.last = now
	}
	if (f.cut || f.dead && !(r.deadBack && up)) && !open {
		return nil, nil, false
	}
	if r.large > 0 && up && proto == 17 && len(b) > r.largeOver && !open {
		r.largeSent++
		if lost := f.small; lost && !r.largeEach || r.largeEach && rand.Float64() < r.large {
			r.largeLost++
			return nil, nil, false
		}
	}
	if r.kind == "begins" && proto == 17 && up && !f.white && f.begun >= 0 {
		if !r.begins.is(f.begun, b[h+8:]) {
			f.begun = -1 // and is none of them any more
		} else if f.begun++; f.begun == len(r.begins) {
			f.white = true
			r.calls++
		}
	}
	if s, ok := segmentOf(b, h); ok && proto == 6 && up && dst.Port() == 443 {
		if s.flags&2 != 0 {
			f.hello, f.began0, f.noTLS = stream{isn: s.seq, reads: r.reads, names: r.resets}, false, false
			if f.down > 0 {
				f.again++
			}
		}
		if r.shownHi > 0 && toCDN && !f.showed && s.flags&0x20 == 0 && f.up < 12 && bytes.Contains(s.payload, []byte(r.own[k.server.Addr().String()])) {
			f.showed = true
			if r.shown++; r.shown > r.shownFirst {
				f.most, f.shows = r.shownLo+rand.IntN(r.shownHi-r.shownLo+1), true
			}
		}
		if len(s.payload) > 0 && !f.hello.done && !f.noTLS {
			if !f.began0 {
				// Of what it is, one that goes by the first packet knows by that.
				f.began0 = true
				if r.inOrder && s.seq != f.hello.isn+1 {
					f.hello.name, f.hello.done = "(out of order)", true
				}
				f.noTLS = r.reads == "first" && !(len(s.payload) >= 5 && s.payload[0] == 22 && s.payload[1] == 3)
				if form, ok := strings.CutPrefix(r.reads, "only:"); ok {
					if f.noTLS = formOf(s, f.hello.isn) == form; !f.noTLS {
						f.hello.name, f.hello.done = r.resets[0], true
					}
				}
			}
			if !f.noTLS && !f.hello.done {
				f.hello.add(s.seq, s.payload, s.flags&0x20 != 0)
			}
			if f.hello.done || f.noTLS {
				r.saw(f.hello.name)
				f.white = f.white || slices.Contains(r.allowed, f.hello.name)
				if (slices.Contains(r.resets, f.hello.name) || f.hello.pieces || f.hello.name == "(out of order)") && !open {
					f.cut, f.stoppedAt = true, now
					r.seen.resets++
					end := s.seq + uint32(len(s.payload))
					if rand.Float64()*100 < r.unheard {
						r.seen.unheard++
						return nil, forged(src, dst, s.seq, s.ack, 0x14, nil), false
					}
					if r.answers == "page" {
						page := []byte("HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
						back = append(back, forged(dst, src, s.ack, end, 0x18, page), forged(dst, src, s.ack+uint32(len(page)), end, 0x14, nil))
					} else {
						back = append(back, forged(dst, src, s.ack, end, 0x14, nil))
					}
					return back, forged(src, dst, s.seq, s.ack, 0x14, nil), false
				}
			}
		}
	}
	if r.h3To > 0 && proto == 17 && toCDN && k.server.Port() == 443 && !open {
		if p := b[h+8:]; up && !f.quic && len(p) > 0 && !isCall(p, true) && !isQuery(p) {
			f.quic = true
			f.till = r.h3From + time.Duration(rand.Int64N(int64(r.h3To-r.h3From)+1))
			if p[0]&0x80 == 0 && rand.Float64() < r.h3Moved { // no beginning: it goes on with another's
				f.till = 0
			}
		}
		if f.quic && now.Sub(f.began) >= f.till {
			f.cut = true
			if f.stoppedAt.IsZero() {
				f.stoppedAt = now
			}
			return nil, nil, false
		}
	}
	if r.poolMost > 0 && proto == 6 && !open {
		if !r.poolAt.IsZero() {
			r.pool = min(r.poolMost, r.pool+r.poolRate*now.Sub(r.poolAt).Seconds())
		}
		r.poolAt = now
		switch {
		case r.pool >= 1:
			r.pool--
		case f.up+f.down >= r.poolLeast:
			f.cut, f.stoppedAt = true, now
			return nil, nil, false
		}
	}
	stop := false
	switch {
	case open:
	case f.shows && f.up+f.down >= f.most:
		stop = true
	case r.kind == "name":
		stop = proto == 6 && k.server.Port() == 443 && !f.white && f.up+f.down >= f.most
	case r.kind == "count":
		stop = f.up+f.down >= f.most && (r.of == "" || proto == 6 && (r.of == "tcp" || (r.of == "cdn-tcp") == toCDN))
	case r.kind == "stun", r.kind == "dns":
		stop = proto == 17 && !f.white && f.up+f.down >= f.most
	case r.kind == "begins":
		stop = proto == 17 && !f.white && f.begun <= 0 && f.up+f.down >= f.most
	case r.kind == "time":
		stop = now.Sub(f.began) >= f.till
	case r.kind == "cut":
		stop = !r.cut.IsZero() && f.began.Before(r.cut)
	case r.kind == "bytes":
		n := f.downBytes
		if r.both {
			n += f.upBytes
		}
		stop = proto == 6 && toCDN && n >= f.brings
	}
	if stop {
		if f.stoppedAt.IsZero() {
			f.stoppedAt = now
		}
		return nil, nil, false
	}
	if up {
		f.up++
		f.upBytes += len(b)
	} else {
		f.down++
		f.downBytes += len(b)
	}
	return nil, nil, true
}

// cutNow stops every connection there is, for good.
func (r *rule) cutNow(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cut = now
}

// isQuery reports whether a datagram is a DNS query, of one question.
func isQuery(p []byte) bool {
	if len(p) < 17 || len(p) > 512 || p[2]&0xf8 != 0 || binary.BigEndian.Uint16(p[4:]) != 1 || binary.BigEndian.Uint16(p[6:]) != 0 || binary.BigEndian.Uint16(p[8:]) != 0 {
		return false
	}
	i := 12
	for i < len(p) && p[i] != 0 {
		if p[i] > 63 {
			return false
		}
		i += 1 + int(p[i])
	}
	return i+5 <= len(p) && binary.BigEndian.Uint16(p[i+3:]) == 1
}

// isCall reports whether a datagram is how a call begins: a STUN binding
// request with a user name and an integrity, or, plain, any.
func isCall(p []byte, plain bool) bool {
	if len(p) < 20 || binary.BigEndian.Uint16(p) != 1 || binary.BigEndian.Uint32(p[4:]) != 0x2112a442 || int(binary.BigEndian.Uint16(p[2:]))+20 != len(p) {
		return false
	}
	user, integrity := false, false
	for i := 20; i+4 <= len(p); {
		kind, n := binary.BigEndian.Uint16(p[i:]), int(binary.BigEndian.Uint16(p[i+2:]))
		user, integrity = user || kind == 0x0006, integrity || kind == 0x0008
		i += 4 + (n+3)&^3
	}
	return plain || user && integrity
}

// stops are when it stopped connections, in seconds since then.
func (r *rule) stops(since time.Time) []float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	at := []float64{}
	for _, f := range r.all {
		if !f.stoppedAt.IsZero() {
			at = append(at, f.stoppedAt.Sub(since).Seconds())
		}
	}
	slices.Sort(at)
	return at
}

// list writes what became of each connection to the file that NETLAB_FLOWS names, if any.
func (r *rule) list() {
	to := os.Getenv("NETLAB_FLOWS")
	if to == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out strings.Builder
	for _, f := range r.all {
		stopped := ""
		if !f.stoppedAt.IsZero() {
			stopped = fmt.Sprintf(", stopped after %.3f s", f.stoppedAt.Sub(f.began).Seconds())
		}
		fmt.Fprintf(&out, "FLOW %s proto %d %s to %s: %d up, %d down, dead %v%s\n", f.began.Format("15:04:05.000"), f.proto, f.client, f.server, f.up, f.down, f.dead, stopped)
	}
	os.WriteFile(to, []byte(out.String()), 0o644)
}

// told is what became of the connections, in short.
func (r *rule) told(since time.Time) (s string, n, stopped, white int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.all {
		if f.began.Before(since) {
			continue
		}
		n++
		if !f.stoppedAt.IsZero() {
			stopped++
		}
		if f.white {
			white++
		}
	}
	s = fmt.Sprintf("%d connections, %d stopped, %d let through whole, %d requests", n, stopped, white, r.calls)
	if r.deadOnes > 0 {
		s += fmt.Sprintf(", %d never answered", r.deadOnes)
	}
	if r.large > 0 {
		s += fmt.Sprintf(", %d of %d packets of more than %d bytes lost", r.largeLost, r.largeSent, r.largeOver)
	}
	again, both := 0, 0
	for _, f := range r.all {
		if again += f.again; f.again > 0 && !f.stoppedAt.IsZero() {
			both++
		}
	}
	if again > 0 {
		s += fmt.Sprintf(", %d over a port used before, %d of those ports stopped", again, both)
	}
	if len(r.seen.read) > 0 {
		s += fmt.Sprintf("; names read %v, %d cut, %d of them without a word, %d decoys arrived", r.seen.read, r.seen.resets, r.seen.unheard, r.seen.arrived)
	}
	return s, n, stopped, white
}
