// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The resolvers a way over DNS of kind "true-dns" goes through, those of its link: on the
// far side of the line, each passing on to the server what is asked of it for the tunnel's
// zone, a while later, as many a second as it lets one ask. And an operator's own, to
// which, with -operator, every query to port 53 is taken, whoever it is for.

const (
	labZone      = "t.lab.test."
	operatorAddr = "198.51.100.53"
)

// resolverRules are how the resolvers are.
type resolverRules struct {
	delay time.Duration // on the way to the server and back, together
	limit int           // queries a second; 0, any number
	// only is the one type of record it answers for the tunnel's names, if set.
	only string
}

// resolver counts what one was asked.
type resolver struct {
	addr  string
	rules resolverRules
	own   bool // the operator's: it answers for other names too, that there are none

	// ways are its sockets to the server, made where the server is: a goroutine
	// has no namespace of its own.
	ways chan net.Conn

	asked, dropped, other atomic.Int64
	mu                    sync.Mutex
	second                time.Time
	now, most             int
	seconds               []int // by the second, from the first query on
}

// lets reports whether one more query is let through now.
func (r *resolver) lets() bool {
	r.asked.Add(1)
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := time.Now().Truncate(time.Second); !s.Equal(r.second) {
		if !r.second.IsZero() {
			r.seconds = append(r.seconds, r.now)
		}
		r.second, r.now = s, 0
	}
	r.now++
	r.most = max(r.most, r.now)
	if r.rules.limit > 0 && r.now > r.rules.limit {
		r.dropped.Add(1)
		return false
	}
	return true
}

// serve answers on port 53 of its address, over UDP and TCP.
func (r *resolver) serve() error {
	pc, err := net.ListenPacket("udp4", r.addr+":53")
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp4", r.addr+":53")
	if err != nil {
		return err
	}
	const most = 512 // queries under way
	r.ways = make(chan net.Conn, most)
	for range most {
		c, err := net.Dial("udp4", serverAddr+":53")
		if err != nil {
			return err
		}
		r.ways <- c
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if q := slices.Clone(b[:n]); r.lets() {
				go func() {
					if a := r.answer(q); a != nil {
						pc.WriteTo(a, from)
					}
				}()
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var mu sync.Mutex
				var size [2]byte
				for {
					c.SetReadDeadline(time.Now().Add(30 * time.Second))
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					q := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, q); err != nil {
						return
					}
					if !r.lets() {
						continue
					}
					go func() {
						if a := r.answer(q); a != nil {
							mu.Lock()
							c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
							mu.Unlock()
						}
					}()
				}
			}()
		}
	}()
	return nil
}

// answer is what it answers q with: the server's answer, for a name in the tunnel's zone,
// or that there is no such name.
func (r *resolver) answer(q []byte) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(q)
	if err != nil {
		return nil
	}
	question, err := p.Question()
	if err != nil {
		return nil
	}
	if !strings.HasSuffix(strings.ToLower(question.Name.String()), labZone) {
		r.other.Add(1)
		time.Sleep(r.rules.delay)
		m := dnsmessage.Message{Header: dnsmessage.Header{ID: h.ID, Response: true, RecursionDesired: true, RecursionAvailable: true, RCode: dnsmessage.RCodeNameError}, Questions: []dnsmessage.Question{question}}
		a, _ := m.Pack()
		return a
	}
	if t := strings.ToLower(strings.TrimPrefix(question.Type.String(), "Type")); r.rules.only != "" && t != r.rules.only {
		return nil
	}
	time.Sleep(r.rules.delay / 2)
	c := <-r.ways
	defer func() { r.ways <- c }()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	c.Write(q)
	b := make([]byte, 4096)
	for {
		n, err := c.Read(b)
		if err != nil {
			return nil
		}
		if n > 2 && b[0] == q[0] && b[1] == q[1] { // not one to the query before
			time.Sleep(r.rules.delay / 2)
			return b[:n]
		}
	}
}

func (r *resolver) told() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := fmt.Sprintf("%s asked %d", r.addr, r.asked.Load())
	if n := len(r.seconds); n > 0 {
		sorted := slices.Sorted(slices.Values(r.seconds))
		s += fmt.Sprintf(" (a second: mid %d, most %d)", sorted[n/2], r.most)
	}
	if n := r.dropped.Load(); n > 0 {
		s += fmt.Sprintf(", %d over its limit", n)
	}
	if n := r.other.Load(); n > 0 {
		s += fmt.Sprintf(", %d for other names", n)
	}
	return s
}

// port53 is what the network does with port 53.
type port53 struct {
	line     dnsLine // what it does with the queries to resolvers, all together
	operator bool    // takes every query to its own resolver
	letters  letters

	mu sync.Mutex
	// shut is what of it is closed: "resolvers", "resolvers-tcp", "itself-udp", "itself-tcp".
	shut map[string]bool
	took map[netip.AddrPort]netip.Addr // where a client's port had gone

	udp, tcp, back atomic.Int64 // packets to the server itself, and from it
}

func (p *port53) set(what string, shut bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shut == nil {
		p.shut = map[string]bool{}
	}
	for w := range strings.SplitSeq(what, "+") {
		p.shut[w] = shut
	}
}

// passes reports whether a packet of port 53's goes on, after changing where it goes, or
// whom it is from, where the operator takes it.
func (p *port53) passes(b []byte, up bool) bool {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 6 && b[9] != 17 {
		return true
	}
	h := int(b[0]&15) * 4
	if len(b) < h+8 {
		return true
	}
	far, port := b[16:20], b[h+2:h+4]
	near := netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:16])), binary.BigEndian.Uint16(b[h:]))
	if !up {
		far, port = b[12:16], b[h:h+2]
		near = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:20])), binary.BigEndian.Uint16(b[h+2:]))
	}
	if binary.BigEndian.Uint16(port) != 53 {
		return true
	}
	at := netip.AddrFrom4([4]byte(far))
	if b[9] == 17 && !p.letters.passes(near, b[h+8:], up) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.operator {
		if up {
			if p.took == nil {
				p.took = map[netip.AddrPort]netip.Addr{}
			}
			p.took[near] = at
			readdress(b, h, far, netip.MustParseAddr(operatorAddr))
		} else if was, ok := p.took[near]; ok && at.String() == operatorAddr {
			readdress(b, h, far, was)
		}
		return true
	}
	if at.String() != serverAddr {
		return !p.shut["resolvers"] && !(b[9] == 6 && p.shut["resolvers-tcp"]) && (b[9] == 6 || p.line.passes(up))
	}
	switch what := map[byte]string{6: "itself-tcp", 17: "itself-udp"}[b[9]]; {
	case p.shut[what]:
		if up {
			p.count(b[9])
		}
		return false
	case up:
		p.count(b[9])
	default:
		p.back.Add(1)
	}
	return true
}

func (p *port53) count(proto byte) {
	if proto == 6 {
		p.tcp.Add(1)
	} else {
		p.udp.Add(1)
	}
}

// readdress writes to in the place of the address at of packet b, whose own header is h
// long, and puts its checksums right (RFC 1624).
func readdress(b []byte, h int, at []byte, to netip.Addr) {
	was, now := slices.Clone(at), to.As4()
	sums := [][]byte{b[10:12]}
	if b[9] == 6 {
		sums = append(sums, b[h+16:h+18])
	} else if b[h+6] != 0 || b[h+7] != 0 {
		sums = append(sums, b[h+6:h+8])
	}
	for _, sum := range sums {
		v := uint32(^binary.BigEndian.Uint16(sum))
		for i := 0; i < 4; i += 2 {
			v += uint32(^binary.BigEndian.Uint16(was[i:])) + uint32(binary.BigEndian.Uint16(now[i:]))
		}
		for v>>16 != 0 {
			v = v&0xffff + v>>16
		}
		binary.BigEndian.PutUint16(sum, ^uint16(v))
	}
	copy(at, now[:])
}

func (p *port53) told(rs []*resolver) string {
	var out []string
	for _, r := range rs {
		if r.asked.Load() > 0 {
			out = append(out, r.told())
		}
	}
	if p.letters.by != "" {
		out = append(out, p.letters.told())
	}
	if p.line.asked.Load() > 0 {
		out = append(out, p.line.told())
	}
	return fmt.Sprintf("port 53: the server itself had %d packets over UDP, %d over TCP, and sent %d; %s", p.udp.Load(), p.tcp.Load(), p.back.Load(), strings.Join(out, "; "))
}
