// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"encoding/binary"
	"errors"
	"log/slog"
	"os"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// An Outlet takes the IP packets a Gateway sends to applications, as a
// tunnel device does.
type Outlet interface {
	// WritePacket takes a packet. It keeps nothing of p, and is called
	// from several goroutines at once.
	WritePacket(p []byte) error
}

// A LargeOutlet is an Outlet that takes packets of TCP that are larger than
// the gateway's MTU. The kernel behind a tunnel device does: it puts what
// they carry together in any case, and one large packet costs it, and the
// gateway, little more than one small one. Nothing else changes with it: the
// MTU stays what applications see and what holds for what they send, and for
// datagrams both ways.
type LargeOutlet interface {
	Outlet
	// LargestPacket is the size of the largest it takes.
	LargestPacket() int
}

const (
	// segments is how many full segments the stack's TCP hands over as one
	// packet. An outlet that takes large packets gets it as it is, and
	// for any other it is cut up here: making one packet of eleven segments
	// and cutting it costs less than having the stack make eleven.
	segments = 11
	// tcpHeaders is what IPv4 and TCP with its timestamps put before the
	// data of a segment.
	tcpHeaders = header.IPv4MinimumSize + header.TCPMinimumSize + 12
	// maxPacket is the most an IP packet holds.
	maxPacket = 65535
)

// outletLink is the link under a gateway's stack. What the stack sends goes to
// the outlet at once, on the goroutine that sent it: no queue between them, and
// no goroutine to be woken for each packet.
type outletLink struct {
	out     Outlet
	mtu     int
	log     *slog.Logger
	large   largePackets
	buffers sync.Pool // *[]byte, each with room for the largest packet

	mu         sync.RWMutex
	dispatcher stack.NetworkDispatcher
}

var (
	_ stack.LinkEndpoint = (*outletLink)(nil)
	_ stack.GSOEndpoint  = (*outletLink)(nil)
)

func newOutletLink(mtu int, out Outlet, log *slog.Logger) *outletLink {
	l := &outletLink{out: out, mtu: mtu, log: log}
	l.large.log = log
	if o, ok := out.(LargeOutlet); ok && o.LargestPacket() > mtu {
		l.large.limit = o.LargestPacket()
	}
	size := min(mtu*segments, maxPacket)
	l.buffers.New = func() any {
		b := make([]byte, size)
		return &b
	}
	return l
}

// GSOMaxSize implements stack.GSOEndpoint: how large TCP makes its packets. TCP
// itself takes the headers' most, and a byte, off for the data.
func (l *outletLink) GSOMaxSize() uint32 {
	data := min((l.mtu-tcpHeaders)*segments, maxPacket-header.TCPTotalHeaderMaximumSize)
	return uint32(data + header.TCPTotalHeaderMaximumSize + 1)
}

// SupportedGSO implements stack.GSOEndpoint: TCP may hand over several segments
// as one packet, whose checksum is made here.
func (*outletLink) SupportedGSO() stack.SupportedGSO { return stack.HostGSOSupported }

// Capabilities implements stack.LinkEndpoint. What applications send comes from
// this machine's own kernel, which made the checksums a moment ago: they are
// not made again to compare.
func (*outletLink) Capabilities() stack.LinkEndpointCapabilities {
	return stack.CapabilityRXChecksumOffload
}

// The rest of stack.LinkEndpoint: a link without addresses or headers.

func (l *outletLink) MTU() uint32                           { return uint32(l.mtu) }
func (*outletLink) SetMTU(uint32)                           {}
func (*outletLink) MaxHeaderLength() uint16                 { return 0 }
func (*outletLink) LinkAddress() tcpip.LinkAddress          { return "" }
func (*outletLink) SetLinkAddress(tcpip.LinkAddress)        {}
func (*outletLink) ARPHardwareType() header.ARPHardwareType { return header.ARPHardwareNone }
func (*outletLink) AddHeader(*stack.PacketBuffer)           {}
func (*outletLink) ParseHeader(*stack.PacketBuffer) bool    { return true }
func (*outletLink) Wait()                                   {}
func (*outletLink) Close()                                  {}
func (*outletLink) SetOnCloseAction(func())                 {}

func (l *outletLink) Attach(d stack.NetworkDispatcher) {
	l.mu.Lock()
	l.dispatcher = d
	l.mu.Unlock()
}

func (l *outletLink) IsAttached() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.dispatcher != nil
}

// deliver hands the stack a packet that came from an application.
func (l *outletLink) deliver(protocol tcpip.NetworkProtocolNumber, packet *stack.PacketBuffer) {
	l.mu.RLock()
	d := l.dispatcher
	l.mu.RUnlock()
	if d != nil {
		d.DeliverNetworkPacket(protocol, packet)
	}
}

// WritePackets implements stack.LinkWriter.
func (l *outletLink) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	buf := l.buffers.Get().(*[]byte)
	defer l.buffers.Put(buf)
	sent := 0
	for _, packet := range packets.AsSlice() {
		err := l.write(packet, *buf)
		if errors.Is(err, os.ErrClosed) {
			return sent, &tcpip.ErrClosedForSend{}
		}
		if err != nil {
			// It is lost, as a packet may be on any link.
			l.log.Debug("a packet was not written to the tunnel device", "err", err)
		}
		sent++
	}
	return sent, nil
}

func (l *outletLink) write(packet *stack.PacketBuffer, buf []byte) error {
	n := 0
	for _, part := range packet.AsSlices() {
		n += copy(buf[n:], part)
	}
	p, gso := buf[:n], packet.GSOOptions
	if gso.Type == stack.GSONone {
		return l.out.WritePacket(p)
	}
	at := int(gso.L3HdrLen) // where TCP begins
	l.large.sending(p, at)
	if n <= l.mtu {
		finishChecksum(p, at)
		return l.out.WritePacket(p)
	}
	if l.large.may(p, at) {
		finishChecksum(p, at)
		err := l.out.WritePacket(p)
		if err == nil || errors.Is(err, os.ErrClosed) {
			return err
		}
		// Nothing is lost by it: the same packet goes out in pieces.
		l.large.refused(err)
	}
	return l.writeCut(p, at, int(gso.MSS))
}

// finishChecksum makes the checksum of the TCP packet that begins at at, in
// which the stack left the sum of the pseudo-header alone.
func finishChecksum(p []byte, at int) {
	field := p[at+header.TCPChecksumOffset:][:2]
	pseudo := binary.BigEndian.Uint16(field)
	field[0], field[1] = 0, 0
	binary.BigEndian.PutUint16(field, ^checksum.Checksum(p[at:], pseudo))
}

// writeCut writes p, a packet with several segments of TCP in it, as packets
// with one segment of at most mss bytes each. It does so in p itself: the
// headers of each go right before its data, over the end of the data of the one
// before it, which has been written by then.
func (l *outletLink) writeCut(p []byte, at, mss int) error {
	tcp := header.TCP(p[at:])
	front := at + int(tcp.DataOffset()) // where the data begins
	var headers [header.IPv6MinimumSize + header.TCPHeaderMaximumSize]byte
	copy(headers[:], p[:front])
	key, first, flags := connectionOf(p, at), tcp.SequenceNumber(), tcp.Flags()
	v4 := p[0]>>4 == 4
	var id uint16
	if v4 {
		id = header.IPv4(p).ID()
	}
	var failed error
	for from := front; from < len(p); id++ {
		to := min(from+mss, len(p))
		q := p[from-front : to]
		copy(q, headers[:front])
		if v4 {
			ip := header.IPv4(q)
			ip.SetTotalLength(uint16(len(q)))
			ip.SetID(id)
			ip.SetChecksum(0)
			ip.SetChecksum(^ip.CalculateChecksum())
		} else {
			header.IPv6(q).SetPayloadLength(uint16(len(q) - at))
		}
		segment := header.TCP(q[at:])
		segment.SetSequenceNumber(first + uint32(from-front))
		if to < len(p) {
			// The end is the last one's to say.
			segment.SetFlags(uint8(flags &^ (header.TCPFlagFin | header.TCPFlagPsh)))
		}
		segment.SetChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, key.src, key.dst, uint16(len(q)-at)))
		finishChecksum(q, at)
		if err := l.out.WritePacket(q); errors.Is(err, os.ErrClosed) {
			return err
		} else if err != nil {
			failed = err
		}
		from = to
	}
	return failed
}

// connection names one direction of a TCP connection.
type connection struct {
	src, dst         tcpip.Address
	srcPort, dstPort uint16
}

// back is the other direction.
func (c connection) back() connection {
	return connection{src: c.dst, dst: c.src, srcPort: c.dstPort, dstPort: c.srcPort}
}

// connectionOf reads what connection a packet is of, whose TCP begins at at.
func connectionOf(p []byte, at int) connection {
	tcp := header.TCP(p[at:])
	c := connection{srcPort: tcp.SourcePort(), dstPort: tcp.DestinationPort()}
	if p[0]>>4 == 4 {
		ip := header.IPv4(p)
		c.src, c.dst = ip.SourceAddress(), ip.DestinationAddress()
	} else {
		ip := header.IPv6(p)
		c.src, c.dst = ip.SourceAddress(), ip.DestinationAddress()
	}
	return c
}
