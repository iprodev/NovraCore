// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"net/netip"
)

// What a filter that goes by names reads: the client's bytes of a connection
// over TCP, in their order, the first it saw of each place standing (as a
// packet that is sent again with other bytes shows it nothing new); and of an
// urgent byte nothing, but that it is one more byte.

type stream struct {
	isn  uint32
	got  []byte
	have []bool
	done bool   // read
	name string // the name the ClientHello asks for; "" for none that can be read
}

const helloMost = 1 << 14

// add takes a segment.
func (s *stream) add(seq uint32, p []byte) {
	at := int(int32(seq - s.isn - 1))
	if s.done || at < 0 || at+len(p) > helloMost {
		return
	}
	for len(s.got) < at+len(p) {
		s.got, s.have = append(s.got, 0), append(s.have, false)
	}
	for i, b := range p {
		if !s.have[at+i] {
			s.got[at+i], s.have[at+i] = b, true
		}
	}
	n := 0
	for n < len(s.have) && s.have[n] {
		n++
	}
	s.name, s.done = nameIn(s.got[:n])
}

// nameIn is the name the ClientHello in b asks for, once it is whole, or what
// begins b is no such thing.
func nameIn(b []byte) (name string, done bool) {
	var hello []byte
	for {
		if len(b) < 5 {
			return "", false
		}
		if b[0] != 22 {
			return "", true
		}
		n := int(binary.BigEndian.Uint16(b[3:]))
		hello = append(hello, b[5:min(len(b), 5+n)]...)
		if len(hello) >= 4 {
			if hello[0] != 1 {
				return "", true
			}
			if whole := 4 + int(hello[1])<<16 + int(hello[2])<<8 + int(hello[3]); len(hello) >= whole {
				return readName(hello[4:whole]), true
			}
		}
		if len(b) < 5+n {
			return "", false
		}
		b = b[5+n:]
	}
}

func readName(h []byte) string {
	skip := func(size int) bool {
		if len(h) < size {
			return false
		}
		n := 0
		for _, b := range h[:size] {
			n = n<<8 | int(b)
		}
		if len(h) < size+n {
			return false
		}
		h = h[size+n:]
		return true
	}
	if len(h) < 34 {
		return ""
	}
	h = h[34:]
	if !skip(1) || !skip(2) || !skip(1) || len(h) < 2 {
		return ""
	}
	h = h[2:]
	for len(h) >= 4 {
		kind, n := binary.BigEndian.Uint16(h), int(binary.BigEndian.Uint16(h[2:]))
		if len(h) < 4+n {
			return ""
		}
		if e := h[4 : 4+n]; kind == 0 && n > 5 {
			if l := int(binary.BigEndian.Uint16(e[3:])); len(e) >= 5+l {
				return string(e[5 : 5+l])
			}
			return ""
		}
		h = h[4+n:]
	}
	return ""
}

// sum is the internet's checksum of b, begun with s.
func sum(b []byte, s uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)&1 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

func header(proto byte, src, dst netip.Addr, n int) []byte {
	b := make([]byte, 20+n)
	b[0], b[8], b[9] = 0x45, 60, proto
	binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
	s, d := src.As4(), dst.As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	binary.BigEndian.PutUint16(b[10:], sum(b[:20], 0))
	return b
}

// reset is a packet that ends the connection from src to dst.
func reset(src, dst netip.AddrPort, seq, ack uint32) []byte {
	b := header(6, src.Addr(), dst.Addr(), 20)
	t := b[20:]
	binary.BigEndian.PutUint16(t, src.Port())
	binary.BigEndian.PutUint16(t[2:], dst.Port())
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], ack)
	t[12], t[13] = 5<<4, 0x14 // RST, ACK
	pseudo := uint32(6 + 20)
	for i := 12; i < 20; i += 2 {
		pseudo += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	binary.BigEndian.PutUint16(t[16:], sum(t, pseudo))
	return b
}

// tooFar is what the router from says of packet b that ended there.
func tooFar(from netip.Addr, b []byte) []byte {
	h := int(b[0]&15) * 4
	what := b[:min(len(b), h+8)]
	out := header(1, from, netip.AddrFrom4([4]byte(b[12:16])), 8+len(what))
	out[20] = 11
	copy(out[28:], what)
	binary.BigEndian.PutUint16(out[22:], sum(out[20:], 0))
	return out
}

// router is one on the way, by how many are before it.
func router(n int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, byte(n + 1)}) }

// sawNames is what came to the CDN that was not to, and what the filter read.
type sawNames struct {
	read    map[string]int // by the name a connection's hello showed
	arrived int            // decoys that reached the CDN
	resets  int
}

func (r *rule) saw(name string) {
	if r.seen.read == nil {
		r.seen.read = map[string]int{}
	}
	if name == "" {
		name = "(none)"
	}
	r.seen.read[name]++
}

// segment is what is read of a TCP packet.
type segment struct {
	seq, ack uint32
	flags    byte
	payload  []byte
}

func segmentOf(b []byte, h int) (segment, bool) {
	t := b[h:]
	if len(t) < 20 {
		return segment{}, false
	}
	off := int(t[12]>>4) * 4
	if len(t) < off {
		return segment{}, false
	}
	return segment{binary.BigEndian.Uint32(t[4:]), binary.BigEndian.Uint32(t[8:]), t[13], t[off:]}, true
}
