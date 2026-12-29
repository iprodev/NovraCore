// SPDX-License-Identifier: AGPL-3.0-or-later

// Package udpsrc has a server answer over UDP from the address it was asked at.
//
// A socket on all of a machine's addresses sends from the one the system picks for where
// the packet goes: as a rule the first of the line it goes out by. TCP keeps an address for
// each connection; for UDP the program has to. On a machine with several addresses, who
// reached it by another than that one is answered from an address they never asked, and
// their system, or the NAT before it, drops it. So the system is asked where each packet
// came to, and told to send the answer from there.
package udpsrc

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"syscall"
)

// Conn is a UDP socket that says which of this machine's addresses a packet came to, and
// sends from the one it is told. The zero address is none in particular: what is sent from
// that leaves as the system has it. Packets are read by one goroutine at a time, and sent by
// any.
type Conn struct {
	*net.UDPConn
	// asks says that the system tells where packets come to. It is not asked of a socket
	// on one address, which sends from that.
	asks bool
	rbuf [128]byte
	// ready is what the system was told with the packet sent last, and cut, with the last
	// ones sent together.
	ready, cut atomic.Pointer[ready]
	// cuts says that the system takes many packets at once.
	cuts atomic.Bool
}

type ready struct {
	at   netip.Addr
	size int // of each packet, where many are sent
	told []byte
}

// New returns c as one.
func New(c *net.UDPConn) *Conn {
	s := &Conn{UDPConn: c}
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if raw, err := c.SyscallConn(); err == nil {
		raw.Control(func(fd uintptr) {
			s.asks = ok && a.IP.IsUnspecified() && ask(fd)
			s.cuts.Store(canCut(fd))
		})
	}
	return s
}

// ReadPacket reads a packet: who sent it, and where it came to.
func (c *Conn) ReadPacket(b []byte) (n int, from netip.AddrPort, at netip.Addr, err error) {
	if !c.asks {
		n, from, err = c.UDPConn.ReadFromUDPAddrPort(b)
		return n, from, at, err
	}
	n, said, _, from, err := c.UDPConn.ReadMsgUDPAddrPort(b, c.rbuf[:])
	if err == nil {
		at = cameTo(c.rbuf[:said])
	}
	return n, from, at, err
}

// WritePacket sends a packet to to, from at.
func (c *Conn) WritePacket(b []byte, to netip.AddrPort, at netip.Addr) (int, error) {
	if !at.IsValid() {
		return c.UDPConn.WriteToUDPAddrPort(b, to)
	}
	r := c.ready.Load()
	if r == nil || r.at != at {
		r = &ready{at: at, told: sendFrom(at)}
		c.ready.Store(r)
	}
	n, _, err := c.UDPConn.WriteMsgUDPAddrPort(b, r.told, to)
	if err != nil && notOurs(err) {
		// The address is not this machine's any more.
		return c.UDPConn.WriteToUDPAddrPort(b, to)
	}
	return n, err
}

// TakesSegments reports whether WriteSegments is one call to the system.
func (c *Conn) TakesSegments() bool { return c.cuts.Load() }

// WriteSegments sends the packets in b to to, from at: each is size bytes long, but for the
// last, which may be shorter. The system is given all of them at once, and cuts them as they
// leave, or has the network card do it.
func (c *Conn) WriteSegments(b []byte, size int, to netip.AddrPort, at netip.Addr) error {
	if len(b) > size && c.cuts.Load() {
		r := c.cut.Load()
		if r == nil || r.at != at || r.size != size {
			r = &ready{at: at, size: size, told: cutInto(size)}
			if at.IsValid() {
				r.told = append(r.told, sendFrom(at)...)
			}
			c.cut.Store(r)
		}
		_, _, err := c.UDPConn.WriteMsgUDPAddrPort(b, r.told, to)
		if err == nil {
			return nil
		}
		if cannotCut(err) {
			c.cuts.Store(false)
		}
		// One by one, then, which says what is wrong if it is not that they are many:
		// larger than the line takes, they may be let through in fragments.
	}
	for p := range slices.Chunk(b, size) {
		if _, err := c.WritePacket(p, to, at); err != nil {
			return err
		}
	}
	return nil
}

// notOurs reports whether err is what a system says of an address to send from that it does
// not have: Linux, that the network is unreachable for IPv4, and an invalid argument for IPv6.
func notOurs(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

// Addr is who sent a packet, and where it came to: what is sent to it by Conn.WriteTo leaves
// from there.
type Addr struct {
	net.UDPAddr
	At netip.Addr
}

// Peer is who a is, without where it sent to: as others know addresses.
func Peer(a net.Addr) net.Addr {
	if of, ok := a.(*Addr); ok {
		return &of.UDPAddr
	}
	return a
}

// ReadFrom is ReadPacket; what it returns is an *Addr.
func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, at, err := c.ReadPacket(b)
	if err != nil {
		return n, nil, err
	}
	return n, &Addr{UDPAddr: *net.UDPAddrFromAddrPort(from), At: at}, nil
}

// WriteTo sends to an *Addr from where that sent to, and to any other as the system has it.
func (c *Conn) WriteTo(b []byte, to net.Addr) (int, error) {
	if a, ok := to.(*Addr); ok {
		return c.WritePacket(b, a.AddrPort(), a.At)
	}
	return c.UDPConn.WriteTo(b, to)
}
