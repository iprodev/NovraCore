// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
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
	// stands, if both are set: of every standsEvery the line carries nothing
	// for standsFor.
	standsEvery, standsFor time.Duration
	began                  time.Time
	open                   atomic.Bool // the rule holds no more
	// hops is how many routers there are to the server's end, the filter at the
	// filterAt'th; each takes one off what a packet of the client's may go
	// through, and, says, tells of one that ended there.
	hops, filterAt int
	says           bool
}

type item struct {
	at time.Time
	b  []byte
}

type pipe struct {
	out   *os.File
	q     chan item
	delay time.Duration
	rate  float64 // bytes a second
	loss  float64
	free  time.Time // when the line has sent what it was given
	bytes atomic.Int64
}

// backlog is how much a line holds back before it drops.
var backlog = 300 * time.Millisecond

func (p *pipe) send(b []byte, now time.Time) {
	if p.loss > 0 && rand.Float64() < p.loss {
		return
	}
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

func (p *pipe) run() {
	for it := range p.q {
		if d := time.Until(it.at); d > 0 {
			time.Sleep(d)
		}
		p.bytes.Add(int64(len(it.b)))
		p.out.Write(it.b)
	}
}

func (l *line) read(from *os.File, up bool) {
	p := &l.down
	if up {
		p = &l.up
	}
	for {
		b := make([]byte, 2048)
		n, err := from.Read(b)
		if err != nil {
			return
		}
		now := time.Now()
		if l.standsEvery > 0 && now.Sub(l.began)%l.standsEvery > l.standsEvery-l.standsFor {
			continue
		}
		far := n >= 20 && b[0]>>4 == 4 && up && l.hops > 0 && int(b[8]) <= l.hops
		if !far || int(b[8]) > l.filterAt {
			back, on, passes := l.rule.passes(b[:n], up, now, l.open.Load())
			if back != nil {
				l.down.send(back, now)
				l.up.send(on, now)
			}
			if !passes {
				continue
			}
		}
		if far {
			if at := int(b[8]) - 1; l.says && at >= 0 {
				l.down.send(tooFar(router(at), b[:n]), now)
			}
			continue
		}
		if up {
			l.rule.arrives(b[:n])
		}
		p.send(b[:n], now)
	}
}

// rule is what a filter lets through.
type rule struct {
	// kind: "" for all; "count", so many packets of each connection, both
	// ways together; "stun", the same, but for a flow over UDP that begins as
	// a call does, which is let through whole; "time", for so long.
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
	// brings is how many bytes, for "bytes", a connection over TCP to the CDN
	// brings before it is stopped.
	brings int
	// dark is what is never answered: "cdn-tcp", "cdn-udp", "server".
	dark []string
	// forget is after how long without a packet of the client's (or, any, of
	// either) a connection is one not seen before.
	forget time.Duration
	any    bool
	// plain has the simple request of before count as a call's beginning too.
	plain bool
	// inbound is what a packet of the server's on a connection not known, or
	// forgotten, does: "pass", "drop", or "begin" one, which is no call.
	inbound string
	// Of a connection over TCP to port 443: allowed are the names it may show,
	// for kind "name", which has the others carry so many packets and no more;
	// resets those that have it cut, whatever the kind; and own the one that is
	// to come to the CDN, alone.
	allowed, resets []string
	own             string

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
	downBytes              int
	most                   int
	till                   time.Duration
	white, cut             bool
	hello                  stream
}

// arrives reads what comes to the server's end, for a decoy among it.
func (r *rule) arrives(b []byte) {
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != 6 {
		return
	}
	h := int(b[0]&15) * 4
	s, ok := segmentOf(b, h)
	if !ok || r.own == "" || binary.BigEndian.Uint16(b[h+2:]) != 443 {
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
		if c.add(s.seq, s.payload); c.done && c.name != r.own {
			r.seen.arrived++
		}
	}
}

// passes reports whether a packet goes on; back and on, if given, end its
// connection instead, at the client's end and at the server's.
func (r *rule) passes(b []byte, up bool, now time.Time, open bool) (back, on []byte, passes bool) {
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
	toCDN := k.server.Addr().String() == cdnAddr
	if len(r.dark) > 0 && !open {
		what := "server"
		switch {
		case toCDN && proto == 6:
			what = "cdn-tcp"
		case toCDN:
			what = "cdn-udp"
		}
		if (toCDN || k.server.Addr().String() == serverAddr) && slices.Contains(r.dark, what) {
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
		if r.to > 0 {
			f.till = r.from + time.Duration(rand.Int64N(int64(r.to-r.from)+1))
		}
		r.flows[k] = f
		r.all = append(r.all, f)
	}
	if up || r.any {
		f.last = now
	}
	if f.cut && !open {
		return nil, nil, false
	}
	if s, ok := segmentOf(b, h); ok && proto == 6 && up && dst.Port() == 443 {
		if s.flags&2 != 0 {
			f.hello = stream{isn: s.seq}
		}
		if read := f.hello.done; len(s.payload) > 0 && !read {
			if f.hello.add(s.seq, s.payload); f.hello.done {
				r.saw(f.hello.name)
				f.white = f.white || slices.Contains(r.allowed, f.hello.name)
				if slices.Contains(r.resets, f.hello.name) && !open {
					f.cut, f.stoppedAt = true, now
					r.seen.resets++
					end := s.seq + uint32(len(s.payload))
					return reset(dst, src, s.ack, end), reset(src, dst, s.seq, s.ack), false
				}
			}
		}
	}
	stop := false
	switch {
	case open:
	case r.kind == "name":
		stop = proto == 6 && k.server.Port() == 443 && !f.white && f.up+f.down >= f.most
	case r.kind == "count":
		stop = f.up+f.down >= f.most
	case r.kind == "stun":
		stop = proto == 17 && !f.white && f.up+f.down >= f.most
	case r.kind == "time":
		stop = now.Sub(f.began) >= f.till
	case r.kind == "cut":
		stop = !r.cut.IsZero() && f.began.Before(r.cut)
	case r.kind == "bytes":
		stop = proto == 6 && toCDN && f.downBytes >= r.brings
	}
	if stop {
		if f.stoppedAt.IsZero() {
			f.stoppedAt = now
		}
		return nil, nil, false
	}
	if up {
		f.up++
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
	if len(r.seen.read) > 0 {
		s += fmt.Sprintf("; names read %v, %d cut, %d decoys arrived", r.seen.read, r.seen.resets, r.seen.arrived)
	}
	return s, n, stopped, white
}
