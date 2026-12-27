// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"bytes"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

// WritePackets hands the gateway IP packets applications sent, in the order they
// came, as WritePacket hands it one. Those that are the data of one connection,
// one right after the other, go to the stack as one packet: it is then taken in,
// the connection's reader woken and the data acknowledged once, not once for
// each. The gateway keeps nothing of them.
func (g *Gateway) WritePackets(packets [][]byte) {
	for len(packets) > 0 {
		n, size := run(packets)
		if n == 1 {
			g.WritePacket(packets[0])
		} else {
			g.writeMerged(packets[:n], size)
		}
		packets = packets[n:]
	}
}

// writeMerged hands the stack a run of packets as one of size bytes.
func (g *Gateway) writeMerged(packets [][]byte, size int) {
	if g.ctx.Err() != nil {
		return
	}
	first, at := packets[0], tcpAt(packets[0])
	front := dataAt(first, at)
	g.link.large.heard(first, at)
	view := buffer.NewViewSize(size)
	p := view.AsSlice()
	n := copy(p, first)
	for _, next := range packets[1:] {
		n += copy(p[n:], next[front:])
	}
	v4 := p[0]>>4 == 4
	if v4 {
		header.IPv4(p).SetTotalLength(uint16(size))
	} else {
		header.IPv6(p).SetPayloadLength(uint16(size - at))
	}
	// The end of the data is what the last of them says of it. The checksums
	// are left as they were: the link's are not looked at (Capabilities).
	header.TCP(p[at:]).SetFlags(uint8(header.TCP(packets[len(packets)-1][at:]).Flags()))
	g.inject(v4, buffer.MakeWithView(view))
}

// run returns how many of the packets, from the first on, are the data of one
// connection, each beginning where the one before it ended and like it in all
// else, and the size of the packet they make together.
func run(packets [][]byte) (n, size int) {
	first := packets[0]
	size = len(first)
	at, ok := plainData(first)
	if !ok {
		return 1, size
	}
	front := dataAt(first, at)
	next := dataEnd(first, at)
	for n = 1; n < len(packets); n++ {
		p := packets[n]
		if header.TCP(packets[n-1][at:]).Flags().Contains(header.TCPFlagFin) {
			break // nothing comes after it
		}
		if other, ok := plainData(p); !ok || other != at || dataAt(p, at) != front || size+len(p)-front > maxPacket ||
			header.TCP(p[at:]).SequenceNumber() != next || !alike(first, p, at, front) {
			break
		}
		size += len(p) - front
		next = dataEnd(p, at)
	}
	return n, size
}

// tcpAt returns where TCP begins in p, an IP packet, or 0 if it is not one of
// TCP. Headers that stand between, of IPv6, are not looked through.
func tcpAt(p []byte) int {
	switch {
	case p[0]>>4 == 4 && len(p) >= header.IPv4MinimumSize && p[9] == uint8(header.TCPProtocolNumber):
		return int(p[0]&15) * 4
	case p[0]>>4 == 6 && len(p) >= header.IPv6MinimumSize && p[6] == uint8(header.TCPProtocolNumber):
		return header.IPv6MinimumSize
	}
	return 0
}

// dataAt returns where the data of p begins, whose TCP begins at at.
func dataAt(p []byte, at int) int { return at + int(header.TCP(p[at:]).DataOffset()) }

// plainData reports whether p is an ordinary packet of data in a connection:
// whole, as long as it says, without options of IP and without a flag that means
// more than data and its end; and where TCP begins in it.
func plainData(p []byte) (at int, ok bool) {
	if len(p) == 0 {
		return 0, false
	}
	if at = tcpAt(p); at == 0 || len(p) < at+header.TCPMinimumSize {
		return 0, false
	}
	if p[0]>>4 == 4 {
		ip := header.IPv4(p)
		if at != header.IPv4MinimumSize || int(ip.TotalLength()) != len(p) || ip.More() || ip.FragmentOffset() != 0 {
			return 0, false
		}
	} else if int(header.IPv6(p).PayloadLength()) != len(p)-at {
		return 0, false
	}
	tcp := header.TCP(p[at:])
	front := dataAt(p, at)
	return at, int(tcp.DataOffset()) >= header.TCPMinimumSize && front < len(p) &&
		tcp.Flags()&^(header.TCPFlagPsh|header.TCPFlagFin) == header.TCPFlagAck
}

// alike reports whether p has the headers of first, but for the lengths, the
// checksums, what tells one packet from the next (IPv4's identification, TCP's
// sequence number), and where the data ends (PSH, FIN).
func alike(first, p []byte, at, front int) bool {
	same := func(from, to int) bool { return bytes.Equal(first[from:to], p[from:to]) }
	if p[0]>>4 == 4 {
		// The type of service; the time to live; the addresses.
		if !same(0, 2) || !same(8, 9) || !same(12, 20) {
			return false
		}
	} else if !same(0, 4) || !same(7, 40) {
		// The class and the flow; the hop limit and the addresses.
		return false
	}
	// The ports; what is acknowledged; the window; the urgent pointer and the
	// options, the timestamps among them.
	return same(at, at+4) && same(at+8, at+12) && same(at+14, at+16) && same(at+18, front)
}
