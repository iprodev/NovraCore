// SPDX-License-Identifier: AGPL-3.0-or-later

// Package netstack is a TCP/IP stack in user space with one interface whose
// packets the caller carries. An exit that tunnels IP packets, such as a
// WARP exit, puts one on its end of the tunnel: what the stack sends goes
// into the tunnel, what comes out of the tunnel goes to the stack, and
// streams and datagrams are dialled from the stack as from a host.
//
// The stack is gVisor's, set up here so that its TCP can be told how to
// behave: see New.
package netstack

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/transport"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	// nic is the stack's one interface.
	nic = 1
	// queue is how many packets the stack may have waiting to be read
	// before it drops them, as an interface with a full queue does.
	queue = 1024
	// minAttempt is the least time one resolver, or one address of a
	// name, gets before the next is tried. lookupTime and connectTime are
	// what each gets when the caller sets no limit of its own.
	minAttempt  = 2 * time.Second
	lookupTime  = 5 * time.Second
	connectTime = 10 * time.Second
)

// Stack is a TCP/IP stack with one interface. Its methods may be called
// from any goroutine.
type Stack struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	dns    []netip.Addr // the resolvers the stack can reach
	v4, v6 bool
	mtu    int

	ctx    context.Context // done when the stack is closed
	cancel context.CancelFunc
	once   sync.Once

	came  atomic.Uint64 // bytes of packets that arrived
	heard atomic.Int64  // when the last did, in nanoseconds since the epoch
	// waits is when the first packet went since one last arrived, in nanoseconds
	// since made; 0 if none did. waiting is called as it is set.
	made    time.Time
	waits   atomic.Int64
	waiting atomic.Pointer[func()]
	// more is that the last packet to arrive was one of TCP in the midst of something, as far
	// as can be told: about as large as they get, which the last of something mostly is not.
	// What says that it came is waited after, too, then.
	more atomic.Bool
}

// newStack makes gVisor's stack, with TCP told how to behave. A host delivers
// what it sends to its own addresses to itself; a gateway, to which every
// address is its own, must not.
func newStack(host bool) (*stack.Stack, error) {
	inner := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        host,
	})

	// Selective acknowledgements are off unless asked for.
	sack := tcpip.TCPSACKEnabled(true)
	if err := inner.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		return nil, fmt.Errorf("netstack: enabling SACK: %v", err)
	}
	// RACK loss detection is on unless turned off, and this stack's does
	// badly on the loss a tunnel produces, where a short queue drops a
	// run of packets. Two things were seen with it. Uploads through the
	// MASQUE exit's test tunnel hung for good in about one run in thirty:
	// the sender probed with its last segment, saw that one acknowledged,
	// and then neither sent the missing segments again nor ran a timer
	// that would have; there were none in 170 runs with RACK off. And
	// 300 KiB through a queue of 32 packets took three seconds in most
	// runs, against half a second with RACK off. Without RACK, loss is
	// found by duplicate acknowledgements and the retransmission timer,
	// which costs a fifth of a second when the very end of a stream is
	// lost and has not been seen to fail.
	recovery := tcpip.TCPRecovery(0)
	if err := inner.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		return nil, fmt.Errorf("netstack: turning RACK off: %v", err)
	}

	return inner, nil
}

// New returns a stack with the addresses given on its interface, a route to
// everywhere through it, and names looked up at the resolvers given, which
// are reached through the stack like everything else. The largest packet it
// sends is of mtu bytes.
func New(addresses, resolvers []netip.Addr, mtu int) (*Stack, error) {
	inner, err := newStack(true)
	if err != nil {
		return nil, err
	}
	s := &Stack{stack: inner, link: channel.New(queue, uint32(mtu), ""), mtu: mtu, made: time.Now()}
	s.ctx, s.cancel = context.WithCancel(context.Background())

	if err := s.stack.CreateNIC(nic, s.link); err != nil {
		return nil, fmt.Errorf("netstack: %v", err)
	}
	for _, a := range addresses {
		a = a.Unmap()
		protocol := tcpip.NetworkProtocolNumber(ipv6.ProtocolNumber)
		if a.Is4() {
			protocol, s.v4 = ipv4.ProtocolNumber, true
		} else {
			s.v6 = true
		}
		address := tcpip.ProtocolAddress{Protocol: protocol, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
		if err := s.stack.AddProtocolAddress(nic, address, stack.AddressProperties{}); err != nil {
			return nil, fmt.Errorf("netstack: address %s: %v", a, err)
		}
	}
	if s.v4 {
		s.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: nic})
	}
	if s.v6 {
		s.stack.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: nic})
	}

	// A resolver of a family the stack has no address in is out of its
	// reach.
	for _, r := range resolvers {
		if r = r.Unmap(); s.Reaches(r) {
			s.dns = append(s.dns, r)
		}
	}
	return s, nil
}

// MTU returns the size of the largest packet the stack sends.
func (s *Stack) MTU() int { return s.mtu }

// ReadPacket waits for the next IP packet the stack sends and copies it
// into p, which should have room for the MTU. After Close it returns
// os.ErrClosed.
func (s *Stack) ReadPacket(p []byte) (int, error) {
	packet := s.link.ReadContext(s.ctx)
	if packet == nil {
		return 0, os.ErrClosed
	}
	view := packet.ToView()
	packet.DecRef()
	n := copy(p, view.AsSlice())
	view.Release()
	if s.waits.Load() == 0 && (s.more.Load() || isAnswered(p[:n])) && s.waits.CompareAndSwap(0, max(int64(time.Since(s.made)), 1)) {
		if f := s.waiting.Load(); f != nil {
			(*f)()
		}
	}
	return n, nil
}

// WritePacket hands the stack an IP packet that arrived for it. The stack
// keeps nothing of p. What is not an IP packet is dropped.
func (s *Stack) WritePacket(p []byte) {
	if len(p) == 0 || s.ctx.Err() != nil {
		return
	}
	var protocol tcpip.NetworkProtocolNumber
	large, of := len(p) >= s.mtu-largeLess, byte(0)
	switch p[0] >> 4 {
	case 4:
		protocol = ipv4.ProtocolNumber
		if large {
			of = p[9]
		}
	case 6:
		protocol = ipv6.ProtocolNumber
		if large {
			of = p[6]
		}
	default:
		return
	}
	s.more.Store(of == byte(header.TCPProtocolNumber))
	s.came.Add(uint64(len(p)))
	s.heard.Store(time.Now().UnixNano())
	s.waits.Store(0)
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	s.link.InjectInbound(protocol, packet)
	packet.DecRef()
}

// Came returns how many bytes of packets have arrived for the stack, and when the
// last of them did; the zero time if none has.
func (s *Stack) Came() (uint64, time.Time) {
	if at := s.heard.Load(); at != 0 {
		return s.came.Load(), time.Unix(0, at)
	}
	return 0, time.Time{}
}

// largeLess is how much smaller than the largest a packet may be to count as large (more).
const largeLess = 80

// isAnswered reports whether something is to come for the packet p, as far as can be told:
// not for one of TCP that only says what came.
func isAnswered(p []byte) bool {
	if len(p) < header.IPv4MinimumSize {
		return false
	}
	var of tcpip.TransportProtocolNumber
	switch header.IPVersion(p) {
	case header.IPv4Version:
		ip := header.IPv4(p)
		if !ip.IsValid(len(p)) {
			return false
		}
		of, p = ip.TransportProtocol(), ip.Payload()
	case header.IPv6Version:
		ip := header.IPv6(p)
		if !ip.IsValid(len(p)) {
			return false
		}
		of, p = ip.TransportProtocol(), ip.Payload()
	}
	if of != header.TCPProtocolNumber || len(p) < header.TCPMinimumSize {
		return true
	}
	tcp := header.TCP(p)
	return tcp.Flags()&(header.TCPFlagSyn|header.TCPFlagFin) != 0 || int(tcp.DataOffset()) < len(p)
}

// Waits returns since when the stack waits for a packet: when the first went that
// something is to come for, since one last arrived; the zero time if none has. In the midst
// of a download that is what says how much of it came.
func (s *Stack) Waits() time.Time {
	if at := s.waits.Load(); at != 0 {
		return s.made.Add(time.Duration(at))
	}
	return time.Time{}
}

// Midst reports whether something was in its midst as the last packet came, as far as can be
// told: more is to come, though the stack may have nothing to send meanwhile.
func (s *Stack) Midst() bool { return s.more.Load() }

// WhenWaiting has f called each time the stack begins to wait. f does not wait
// itself.
func (s *Stack) WhenWaiting(f func()) { s.waiting.Store(&f) }

// WaitAnew has the stack wait no more until another packet goes.
func (s *Stack) WaitAnew() { s.waits.Store(0) }

// Reaches reports whether the stack has an address of a's family, and so a way
// to it.
func (s *Stack) Reaches(a netip.Addr) bool {
	if a = a.Unmap(); a.Is4() {
		return s.v4
	}
	return s.v6
}

// Close shuts the stack down. Everything dialled from it fails from then
// on.
func (s *Stack) Close() error {
	s.once.Do(func() {
		s.cancel()
		s.stack.RemoveNIC(nic)
		s.stack.Close()
		s.link.Close()
	})
	return nil
}

// full returns an address the way the stack takes it.
func full(addr netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	ip := addr.Addr().Unmap()
	protocol := tcpip.NetworkProtocolNumber(ipv6.ProtocolNumber)
	if ip.Is4() {
		protocol = ipv4.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: nic, Addr: tcpip.AddrFromSlice(ip.AsSlice()), Port: addr.Port()}, protocol
}

// dial connects to an address: a stream for "tcp", connected datagrams for
// "udp", with or without a 4 or 6 at the end.
func (s *Stack) dial(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	remote, protocol := full(addr)
	switch network {
	case "tcp", "tcp4", "tcp6":
		conn, err := gonet.DialContextTCP(ctx, s.stack, remote, protocol)
		if err != nil {
			return nil, dialError(err)
		}
		return conn, nil
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(s.stack, nil, &remote, protocol)
	}
	return nil, net.UnknownNetworkError(network)
}

// dialError says why a connection through the stack was not made in the
// terms the rest of Novra knows: whether the far end refused it, which is
// an answer, or nothing came back, which is not. The stack keeps its
// reasons to itself and gives only their text.
func dialError(err error) error {
	var op *net.OpError
	if !errors.As(err, &op) || op.Err == nil {
		return err
	}
	code := transport.DialGeneralFailure
	switch op.Err.Error() {
	case "connection was refused":
		code = transport.DialConnectionRefused
	case "network is unreachable", "no route":
		code = transport.DialNetworkUnreachable
	case "host is unreachable", "no route to host":
		code = transport.DialHostUnreachable
	case "operation timed out":
		code = transport.DialTimeout
	default:
		return err
	}
	return &transport.DialError{Code: code, Err: err}
}

// DialContext connects to address, a host and a port, over network, "tcp"
// or "udp". A host name is looked up at the stack's resolvers, through the
// stack, and its addresses are tried one after the other.
func (s *Stack) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("netstack: port %q", port)
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else if addrs, err = s.lookup(ctx, host); err != nil {
		return nil, err
	}

	var last error
	for i, ip := range addrs {
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if i < len(addrs)-1 {
			// The last address may take all the time there is; the
			// ones before it leave some for the rest.
			attempt, cancel = context.WithTimeout(ctx, share(ctx, len(addrs)-i, connectTime))
		}
		conn, err := s.dial(attempt, network, netip.AddrPortFrom(ip, uint16(number)))
		cancel()
		if err == nil {
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

// lookup returns the addresses of a host name that the stack can reach:
// those of a family it has an address in, IPv4 first. The resolvers are
// asked one after the other: the next one only when the one before gave no
// answer, not when its answer was that there is no such name.
func (s *Stack) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if len(s.dns) == 0 {
		return nil, &net.DNSError{Err: "no resolver the tunnel reaches", Name: host}
	}
	// With the dot the name is looked up as it is, and not also under
	// the domains this device searches, which are none of the tunnel's
	// business.
	name := host
	if name[len(name)-1] != '.' {
		name += "."
	}
	var found []netip.Addr
	var err error
	for i, server := range s.dns {
		// Go's resolver does the asking, over connections through
		// the stack to this server, whichever server it believes it
		// is talking to.
		resolver := &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return s.dial(ctx, network, netip.AddrPortFrom(server, 53))
			},
		}
		attempt, cancel := context.WithTimeout(ctx, share(ctx, len(s.dns)-i, lookupTime))
		found, err = resolver.LookupNetIP(attempt, "ip", name)
		cancel()
		var dnsErr *net.DNSError
		if err == nil || ctx.Err() != nil || (errors.As(err, &dnsErr) && dnsErr.IsNotFound) {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	var v4, v6 []netip.Addr
	for _, a := range found {
		if a = a.Unmap(); a.Is4() && s.v4 {
			v4 = append(v4, a)
		} else if a.Is6() && s.v6 {
			v6 = append(v6, a)
		}
	}
	if len(v4)+len(v6) == 0 {
		return nil, &net.DNSError{Err: "no address of a family the tunnel carries", Name: host, IsNotFound: true}
	}
	return append(v4, v6...), nil
}

// share returns how long one of n things still to try may take: an even
// share of the time ctx has left, or most if ctx has no end, and not less
// than minAttempt, so that the first is not cut short for the sake of the
// rest.
func share(ctx context.Context, n int, most time.Duration) time.Duration {
	deadline, ok := ctx.Deadline()
	if !ok {
		return most
	}
	return max(time.Until(deadline)/time.Duration(n), minAttempt)
}

// ListenTCP listens for streams on an address of the stack.
func (s *Stack) ListenTCP(addr netip.AddrPort) (net.Listener, error) {
	local, protocol := full(addr)
	return gonet.ListenTCP(s.stack, local, protocol)
}

// ListenUDP opens a datagram socket on an address of the stack.
func (s *Stack) ListenUDP(addr netip.AddrPort) (net.PacketConn, error) {
	local, protocol := full(addr)
	return gonet.DialUDP(s.stack, &local, nil, protocol)
}
