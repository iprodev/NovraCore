// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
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
const backlog = 300 * time.Millisecond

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
		if !l.rule.passes(b[:n], up, now, l.open.Load()) {
			continue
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
	// forget is after how long without a packet of the client's (or, any, of
	// either) a connection is one not seen before.
	forget time.Duration
	any    bool
	// plain has the simple request of before count as a call's beginning too.
	plain bool
	// inbound is what a packet of the server's on a connection not known, or
	// forgotten, does: "pass", "drop", or "begin" one, which is no call.
	inbound string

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
	most                   int
	till                   time.Duration
	white                  bool
}

func (r *rule) passes(b []byte, up bool, now time.Time, open bool) bool {
	if len(b) < 28 || b[0]>>4 != 4 {
		return true
	}
	h := int(b[0]&15) * 4
	proto := b[9]
	if proto != 6 && proto != 17 || len(b) < h+8 {
		return true
	}
	src := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:]))
	dst := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[h+2:]))
	k := flowKey{proto, src, dst}
	if !up {
		k = flowKey{proto, dst, src}
	}
	call := proto == 17 && up && isCall(b[h+8:], r.plain)
	r.mu.Lock()
	defer r.mu.Unlock()
	if call {
		r.calls++
	}
	f := r.flows[k]
	if f != nil && r.forget > 0 && now.Sub(f.last) >= r.forget {
		f = nil
	}
	if f == nil && !up && r.inbound != "begin" {
		return open || r.kind == "" || r.inbound == "pass"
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
	stop := false
	switch {
	case open:
	case r.kind == "count":
		stop = f.up+f.down >= f.most
	case r.kind == "stun":
		stop = proto == 17 && !f.white && f.up+f.down >= f.most
	case r.kind == "time":
		stop = now.Sub(f.began) >= f.till
	}
	if stop {
		if f.stoppedAt.IsZero() {
			f.stoppedAt = now
		}
		return false
	}
	if up {
		f.up++
	} else {
		f.down++
	}
	return true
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
	return fmt.Sprintf("%d connections, %d stopped, %d begun as calls, %d requests", n, stopped, white, r.calls), n, stopped, white
}
