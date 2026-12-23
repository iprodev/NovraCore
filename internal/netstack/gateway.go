// SPDX-License-Identifier: AGPL-3.0-or-later

package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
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
	Datagrams(flow Flow, conn net.Conn)
}

// Gateway is a TCP/IP stack that stands where a router would: the packets
// handed to it are what applications send to anywhere at all, and it
// answers for every destination, handing each connection and each flow of
// datagrams to a Handler. An ingress that is given IP packets, as a TUN
// device gives them, puts one behind it.
//
// Echo requests are not answered: there is no telling here whether the
// destination would have.
type Gateway struct {
	stack *stack.Stack
	link  *channel.Endpoint
	mtu   int

	ctx    context.Context // done when the gateway is closed
	cancel context.CancelFunc
	once   sync.Once
}

// NewGateway returns a gateway that sends packets of at most mtu bytes and
// hands what arrives to handler.
func NewGateway(mtu int, handler Handler) (*Gateway, error) {
	inner, link, err := newStack(mtu, false)
	if err != nil {
		return nil, err
	}
	g := &Gateway{stack: inner, link: link, mtu: mtu}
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

	streams := tcp.NewForwarder(inner, 0, pending, func(r *tcp.ForwarderRequest) {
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
				conn, err = resettable{gonet.NewTCPConn(&queue, endpoint), endpoint}, nil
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
		go handler.Datagrams(flowOf(r.ID()), gonet.NewUDPConn(&queue, endpoint))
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

// MTU returns the size of the largest packet the gateway sends.
func (g *Gateway) MTU() int { return g.mtu }

// ReadPacket waits for the next IP packet the gateway sends to an
// application and copies it into p, which should have room for the MTU.
// After Close it returns os.ErrClosed.
func (g *Gateway) ReadPacket(p []byte) (int, error) {
	packet := g.link.ReadContext(g.ctx)
	if packet == nil {
		return 0, os.ErrClosed
	}
	view := packet.ToView()
	packet.DecRef()
	n := copy(p, view.AsSlice())
	view.Release()
	return n, nil
}

// WritePacket hands the gateway an IP packet an application sent. The
// gateway keeps nothing of p. What is not an IP packet is dropped.
func (g *Gateway) WritePacket(p []byte) {
	if len(p) == 0 || g.ctx.Err() != nil {
		return
	}
	var protocol tcpip.NetworkProtocolNumber
	switch p[0] >> 4 {
	case 4:
		protocol = ipv4.ProtocolNumber
	case 6:
		protocol = ipv6.ProtocolNumber
	default:
		return
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	g.link.InjectInbound(protocol, packet)
	packet.DecRef()
}

// Close shuts the gateway down. Every connection and socket it handed out
// fails from then on.
func (g *Gateway) Close() error {
	g.once.Do(func() {
		g.cancel()
		g.stack.RemoveNIC(nic)
		g.stack.Close()
		g.link.Close()
	})
	return nil
}

// resettable is a connection of the gateway that can be ended with a
// reset, so that the application learns that what it got may be cut
// short (transport.Join ends a failed connection with Abort).
type resettable struct {
	*gonet.TCPConn
	endpoint tcpip.Endpoint
}

// Abort resets the connection and lets it go.
func (c resettable) Abort() error {
	c.endpoint.Abort()
	return c.TCPConn.Close()
}
