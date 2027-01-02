// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	// pending is how many connections may be waiting for their handler
	// to decide before new ones are dropped.
	pending = 1024
	// keepaliveIdle and keepaliveEvery are how a connection whose
	// application went away without a word is found: one that was quiet
	// for the first is asked every second, and closed when nine in a row
	// go unanswered.
	keepaliveIdle  = 2 * time.Minute
	keepaliveEvery = 15 * time.Second
	// window is the most that is held of a connection each way. Its
	// application is on this machine, a tenth of a millisecond away, for
	// which it is enough at gigabits a second. More would only be memory;
	// and an upload to a slow network would look finished to the
	// application that much longer before it is.
	window = 256 << 10
)

// A Flow is one connection or one exchange of datagrams: who began it, and
// whom it is for.
type Flow struct {
	Src, Dst netip.AddrPort
}

// A Handler is given what applications send into a Gateway. Its methods
// are called on goroutines of their own.
type Handler interface {
	// Stream is called for every connection an application opens. The
	// handler calls accept to take it, which completes the handshake and
	// returns the connection, or refuse to turn it away with a reset;
	// one of the two, once.
	Stream(flow Flow, accept func() (net.Conn, error), refuse func())
	// Refuses says whether datagrams of flow go nowhere, as is known at
	// once, without waiting for anything: the application is told so
	// (ICMP port unreachable), and need not wait to learn it.
	Refuses(flow Flow) bool
	// Datagrams is called for the first datagram of a flow, with a
	// socket that reads what the application sends to flow.Dst from
	// flow.Src and writes what goes back. The handler closes it.
	Datagrams(flow Flow, conn *Datagrams)
}

// Gateway is a TCP/IP stack that stands where a router would: the packets
// handed to it are what applications send to anywhere at all, and it
// answers for every destination, handing each connection and each flow of
// datagrams to a Handler. An ingress that is given IP packets, as a TUN
// device gives them, puts one behind it. The packets it sends go to an
// Outlet.
//
// Echo requests are not answered: there is no telling here whether the
// destination would have.
type Gateway struct {
	stack *stack.Stack
	link  *outletLink

	ctx    context.Context // done when the gateway is closed
	cancel context.CancelFunc
	once   sync.Once
}

// NewGateway returns a gateway that hands what arrives to handler and sends its
// packets to out: of at most mtu bytes, but for those of TCP where out takes
// larger ones (LargeOutlet). A nil log is none.
func NewGateway(mtu int, out Outlet, handler Handler, log *slog.Logger) (*Gateway, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	inner, err := newStack(false)
	if err != nil {
		return nil, err
	}
	send := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: window, Max: window}
	if err := inner.SetTransportProtocolOption(tcp.ProtocolNumber, &send); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: window, Max: window}
	if err := inner.SetTransportProtocolOption(tcp.ProtocolNumber, &receive); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	// A connection that is over is forgotten at once. The stack would keep its ports for a minute
	// where the far side ended it first (TIME-WAIT), and drop without a word what begins from them
	// meanwhile; the application's system has its port free by then, and may give it to another
	// connection to the same destination. Nothing of the old one is still on its way then, as
	// between two machines it may be: what an application sends comes here in the order it went.
	over := tcpip.TCPTimeWaitTimeoutOption(0)
	if err := inner.SetTransportProtocolOption(tcp.ProtocolNumber, &over); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	link := newOutletLink(mtu, out, log)
	g := &Gateway{stack: inner, link: link}
	g.ctx, g.cancel = context.WithCancel(context.Background())

	if err := inner.CreateNIC(nic, link); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	// The interface takes packets for any address, and answers from any:
	// to the application the answer comes from where it sent to.
	if err := inner.SetPromiscuousMode(nic, true); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	if err := inner.SetSpoofing(nic, true); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	inner.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	inner.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})

	streams := tcp.NewForwarder(inner, window, pending, func(r *tcp.ForwarderRequest) {
		var once sync.Once
		accept := func() (conn net.Conn, err error) {
			err = errors.New("netstack: the connection was decided already")
			once.Do(func() {
				var queue waiter.Queue
				endpoint, failed := r.CreateEndpoint(&queue)
				if failed != nil {
					r.Complete(true)
					err = fmt.Errorf("netstack: %v", failed)
					return
				}
				r.Complete(false)
				endpoint.SocketOptions().SetKeepAlive(true)
				idle, every := tcpip.KeepaliveIdleOption(keepaliveIdle), tcpip.KeepaliveIntervalOption(keepaliveEvery)
				endpoint.SetSockOpt(&idle)
				endpoint.SetSockOpt(&every)
				conn, err = resettable{gonet.NewTCPConn(&queue, endpoint), endpoint, &queue}, nil
			})
			return conn, err
		}
		refuse := func() { once.Do(func() { r.Complete(true) }) }
		handler.Stream(flowOf(r.ID()), accept, refuse)
		refuse() // a handler that decided nothing has refused
	})
	inner.SetTransportProtocolHandler(tcp.ProtocolNumber, streams.HandlePacket)

	datagrams := udp.NewForwarder(inner, func(r *udp.ForwarderRequest) {
		// Called on the goroutine that delivers packets: the endpoint
		// is made here, so that the datagrams that follow find it, and
		// the rest is the handler's, elsewhere.
		var queue waiter.Queue
		endpoint, failed := r.CreateEndpoint(&queue)
		if failed != nil {
			return
		}
		go handler.Datagrams(flowOf(r.ID()), &Datagrams{gonet.NewUDPConn(&queue, endpoint), endpoint, &queue})
	})
	inner.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, packet *stack.PacketBuffer) bool {
		if handler.Refuses(flowOf(id)) {
			return false // the stack answers for a port nobody is on
		}
		return datagrams.HandlePacket(id, packet)
	})
	return g, nil
}

// flowOf reads a flow from the stack's name for it, in which the local end
// is the destination the application asked for.
func flowOf(id stack.TransportEndpointID) Flow {
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return Flow{
		Src: netip.AddrPortFrom(src.Unmap(), id.RemotePort),
		Dst: netip.AddrPortFrom(dst.Unmap(), id.LocalPort),
	}
}

// WritePacket hands the gateway an IP packet an application sent. The
// gateway keeps nothing of p. What is not an IP packet is dropped.
func (g *Gateway) WritePacket(p []byte) {
	if len(p) == 0 || p[0]>>4 != 4 && p[0]>>4 != 6 || g.ctx.Err() != nil {
		return
	}
	if at := tcpAt(p); at != 0 {
		g.link.large.heard(p, at)
	} else {
		g.link.large.tooBig(p)
	}
	g.inject(p[0]>>4 == 4, buffer.MakeWithData(p))
}

// Again hands the gateway a datagram of flow once more, as the application sent it.
// Where the flow's socket was closed, and its handler now refuses the flow, the
// application hears of it at once (Handler.Refuses), not when it sends the next.
func (g *Gateway) Again(flow Flow, payload []byte) {
	src, dst := flow.Src.Addr(), flow.Dst.Addr()
	ip := header.IPv4MinimumSize
	if dst.Is6() {
		ip = header.IPv6MinimumSize
	}
	size := header.UDPMinimumSize + len(payload)
	if ip+size > 65535 || src.Is4() != dst.Is4() || g.ctx.Err() != nil {
		return
	}
	p := make([]byte, ip+size)
	from, to := tcpip.AddrFromSlice(src.AsSlice()), tcpip.AddrFromSlice(dst.AsSlice())
	if dst.Is4() {
		h := header.IPv4(p)
		h.Encode(&header.IPv4Fields{TotalLength: uint16(len(p)), TTL: 64, Protocol: uint8(udp.ProtocolNumber), SrcAddr: from, DstAddr: to})
		h.SetChecksum(^h.CalculateChecksum())
	} else {
		header.IPv6(p).Encode(&header.IPv6Fields{PayloadLength: uint16(size), TransportProtocol: udp.ProtocolNumber, HopLimit: 64, SrcAddr: from, DstAddr: to})
	}
	copy(p[ip+header.UDPMinimumSize:], payload)
	h := header.UDP(p[ip:])
	h.Encode(&header.UDPFields{SrcPort: flow.Src.Port(), DstPort: flow.Dst.Port(), Length: uint16(size)})
	sum := header.PseudoHeaderChecksum(udp.ProtocolNumber, from, to, uint16(size))
	h.SetChecksum(^h.CalculateChecksum(checksum.Checksum(payload, sum)))
	g.inject(dst.Is4(), buffer.MakeWithData(p))
}

// inject hands the stack an IP packet.
func (g *Gateway) inject(v4 bool, payload buffer.Buffer) {
	protocol := tcpip.NetworkProtocolNumber(ipv6.ProtocolNumber)
	if v4 {
		protocol = ipv4.ProtocolNumber
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: payload})
	g.link.deliver(protocol, packet)
	packet.DecRef()
}

// Close shuts the gateway down. Every connection and socket it handed out
// fails from then on.
func (g *Gateway) Close() error {
	g.once.Do(func() {
		g.cancel()
		g.stack.RemoveNIC(nic)
		g.stack.Close()
	})
	return nil
}

// resettable is a connection of the gateway that can be ended with a
// reset, so that the application learns that what it got may be cut
// short (transport.Join ends a failed connection with Abort).
type resettable struct {
	*gonet.TCPConn
	endpoint tcpip.Endpoint
	queue    *waiter.Queue
}

// Abort resets the connection and lets it go.
func (c resettable) Abort() error {
	c.endpoint.Abort()
	return c.TCPConn.Close()
}

// Waits is how much the application sent that was not read yet, and whether it closed the
// connection after that (transport.Backed).
func (c resettable) Waits() (n int, over bool) {
	n, _ = c.endpoint.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
	switch tcp.EndpointState(c.endpoint.State()) {
	case tcp.StateCloseWait, tcp.StateLastAck, tcp.StateClose, tcp.StateError:
		over = true
	}
	return n, over
}

// readBuffers are WriteTo's buffers.
var readBuffers = sync.Pool{New: func() any {
	b := make([]byte, 32<<10)
	return &b
}}

// WriteTo writes what the application sends to w until it has finished, as
// io.Copy would, but holds a buffer only while there is something to put in
// it: a connection that is open and unused has none. It is for a connection
// without a deadline for reading: it does not look at one.
func (c resettable) WriteTo(w io.Writer) (int64, error) {
	readable, done := waitReadable(c.queue)
	defer done()
	var sent int64
	for {
		buf := readBuffers.Get().(*[]byte)
		into := tcpip.SliceWriter(*buf)
		read, failed := c.endpoint.Read(&into, tcpip.ReadOptions{})
		var err error
		if read.Count > 0 {
			var n int
			n, err = w.Write((*buf)[:read.Count])
			sent += int64(n)
			if err == nil && n < read.Count {
				err = io.ErrShortWrite
			}
		}
		readBuffers.Put(buf)
		if err != nil {
			return sent, err
		}
		switch failed.(type) {
		case nil:
		case *tcpip.ErrWouldBlock:
			<-readable
		case *tcpip.ErrClosedForReceive:
			return sent, nil
		default:
			return sent, &net.OpError{Op: "read", Net: "tcp", Source: c.LocalAddr(), Addr: c.RemoteAddr(), Err: errors.New(failed.String())}
		}
	}
}

// waitReadable returns a channel that has something in it when there may be
// something to read on the endpoint queue belongs to, or it ended, until done.
func waitReadable(queue *waiter.Queue) (readable <-chan struct{}, done func()) {
	entry, readable := waiter.NewChannelEntry(waiter.ReadableEvents)
	queue.EventRegister(&entry)
	return readable, func() { queue.EventUnregister(&entry) }
}

// Datagrams is a flow of datagrams of the gateway, as a socket.
type Datagrams struct {
	*gonet.UDPConn
	endpoint tcpip.Endpoint
	queue    *waiter.Queue
}

// errQuiet is what ReadEach returns when there was no datagram for long.
var errQuiet = errors.New("netstack: no datagram for long")

// ReadEach calls do with each datagram the application sends, one after the
// other, until reading or do fails, or none has come for as long as idle and
// last, which says when the flow was last used, is as long ago. It takes a buffer
// from buffers for each datagram, of the size they are, and holds none while it
// waits. It does not look at deadlines.
func (d *Datagrams) ReadEach(idle time.Duration, last func() time.Time, buffers *sync.Pool, do func(p []byte) error) error {
	readable, done := waitReadable(d.queue)
	defer done()
	quiet := time.NewTimer(idle)
	defer quiet.Stop()
	for {
		buf := buffers.Get().(*[]byte)
		into := tcpip.SliceWriter(*buf)
		read, failed := d.endpoint.Read(&into, tcpip.ReadOptions{})
		var err error
		if failed == nil {
			err = do((*buf)[:read.Count])
		}
		buffers.Put(buf)
		if err != nil {
			return err
		}
		switch failed.(type) {
		case nil:
			continue
		case *tcpip.ErrWouldBlock:
		default:
			return errors.New("netstack: " + failed.String())
		}
		for waiting := true; waiting; {
			select {
			case <-readable:
				waiting = false
			case <-quiet.C:
				left := idle - time.Since(last())
				if left <= 0 {
					return errQuiet
				}
				quiet.Reset(left)
			}
		}
	}
}
