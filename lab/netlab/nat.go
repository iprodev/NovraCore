// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"time"
)

// nat is an operator's, which from given times on lets the client's flows over UDP go out
// from another address, and from another port of it: as one does that forgot them, or as a
// phone's address changes. What still comes to the address before is dropped.
type nat struct {
	// each: every flow has an outer port of its own, from the beginning, as where a NAT gives
	// one for each place that a socket sends to.
	each bool
	outs map[natFlow]uint16
	mu   sync.Mutex
	at   []time.Time // when it changes; the n'th address is .n of natAddrs
	back map[natFlow]natFlow
}

// natAddrs is where its addresses are: 198.51.100.1 is the first it changes to.
var natAddrs = [3]byte{198, 51, 100}

type natFlow struct {
	inside, server netip.AddrPort
}

func (n *nat) nth(now time.Time) (k byte) {
	if n.each {
		return 1
	}
	for _, t := range n.at {
		if !now.Before(t) {
			k++
		}
	}
	return k
}

// out rewrites a packet of the client's.
func (n *nat) out(b []byte, now time.Time) {
	if n == nil || len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	k := n.nth(now)
	if k == 0 {
		return
	}
	h := int(b[0]&15) * 4
	f := natFlow{netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:])), netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[h+2:]))}
	port := f.inside.Port() ^ uint16(k)<<8
	if n.each {
		if n.outs == nil {
			n.outs = map[natFlow]uint16{}
		}
		if port = n.outs[f]; port == 0 {
			port = uint16(20011 + 7*len(n.outs)%40000)
			n.outs[f] = port
		}
	}
	to := netip.AddrPortFrom(netip.AddrFrom4([4]byte{natAddrs[0], natAddrs[1], natAddrs[2], k}), port)
	n.back[natFlow{to, f.server}] = f
	copy(b[12:16], to.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[h:], to.Port())
	sumsAnew(b, h)
}

// in rewrites one to the client, and reports whether it is to one of its flows.
func (n *nat) in(b []byte, now time.Time) bool {
	if n == nil || len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		return true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	k := n.nth(now)
	h := int(b[0]&15) * 4
	to := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[h+2:]))
	if k == 0 {
		return true
	}
	if a := to.Addr().As4(); [3]byte(a[:3]) != natAddrs || a[3] != k {
		return false // its address before
	}
	f, ok := n.back[natFlow{to, netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:]))}]
	if !ok {
		return false
	}
	copy(b[16:20], f.inside.Addr().AsSlice())
	binary.BigEndian.PutUint16(b[h+2:], f.inside.Port())
	sumsAnew(b, h)
	return true
}

// sumsAnew counts the sums of a packet over UDP anew: the header's, and none for what is in
// it, which over IPv4 need not have one.
func sumsAnew(b []byte, h int) {
	b[10], b[11] = 0, 0
	var s uint32
	for i := 0; i < h; i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	binary.BigEndian.PutUint16(b[10:], ^uint16(s))
	b[h+6], b[h+7] = 0, 0
}
