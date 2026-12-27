// SPDX-License-Identifier: AGPL-3.0-or-later

package udpsrc

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

const (
	// latelyFor is how long something is kept at least of a peer that is not heard of
	// again.
	latelyFor = 10 * time.Minute
	// latelyMost is of how many peers, twice: anybody can send packets from any address.
	latelyMost = 1 << 16
)

// Lately keeps something of each peer that was heard of lately. It is ready to use.
type Lately[V any] struct {
	mu sync.Mutex
	// now are those heard of since since, and before those of the time before that, which
	// are forgotten together: nothing is ever looked through.
	now, before map[netip.AddrPort]V
	since       time.Time
}

// Put keeps v of p, heard of at at.
func (l *Lately[V]) Put(p netip.AddrPort, v V, at time.Time) {
	p = plain(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.now == nil || at.Sub(l.since) > latelyFor || len(l.now) >= latelyMost {
		l.now, l.before, l.since = map[netip.AddrPort]V{}, l.now, at
	}
	l.now[p] = v
}

// Get returns what is kept of p, the zero V if nothing is.
func (l *Lately[V]) Get(p netip.AddrPort) V {
	p = plain(p)
	l.mu.Lock()
	defer l.mu.Unlock()
	if v, ok := l.now[p]; ok {
		return v
	}
	return l.before[p]
}

// plain is p with an IPv4 address as one, however it was given.
func plain(p netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(p.Addr().Unmap(), p.Port()) }

// Remembering returns c for a library that knows a peer by its *net.UDPAddr alone: what is
// sent to a peer leaves from where it sent to last.
func Remembering(c *Conn) net.PacketConn {
	if !c.asks {
		return c.UDPConn
	}
	return &remembering{Conn: c}
}

type remembering struct {
	*Conn
	last Lately[netip.Addr]
}

func (r *remembering) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, at, err := r.ReadPacket(b)
	if err != nil {
		return n, nil, err
	}
	r.last.Put(from, at, time.Now())
	return n, net.UDPAddrFromAddrPort(from), nil
}

func (r *remembering) WriteTo(b []byte, to net.Addr) (int, error) {
	a, ok := to.(*net.UDPAddr)
	if !ok {
		return r.UDPConn.WriteTo(b, to)
	}
	return r.WritePacket(b, a.AddrPort(), r.last.Get(a.AddrPort()))
}
