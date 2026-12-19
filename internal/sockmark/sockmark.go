// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sockmark keeps the engine's own traffic out of its own tunnel
// device.
//
// With a TUN device up, the system sends everything into it, and that
// would include what the engine sends to carry the tunnel: the packets
// would come back to the engine to be tunnelled again, for ever. On Linux
// the way out is a mark: the routing rules that send traffic into the
// device leave marked packets alone, and every socket the engine opens
// towards the network carries the mark.
//
// macOS and Windows have no marks. There the routes into the device are
// narrower than the system's default route, and the engine's sockets are
// bound to the interface that default route goes out of (SetInterface):
// a bound socket goes by that interface's own routes, which the device's
// do not change. A socket to an address of this machine is not bound.
//
// The mark is the process's: there is one engine in a process. While none
// is set, which is all the time on systems without marks, the functions
// here open sockets as the net package does.
package sockmark

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
)

var mark atomic.Uint32

// Set makes every socket opened from now on carry mark; zero, none.
// Sockets that are open keep what they have.
func Set(m uint32) { mark.Store(m) }

// Get returns the mark sockets are opened with; zero, none.
func Get() uint32 { return mark.Load() }

// bound says which interface the engine's own sockets go out of, by its
// index; zero for none. A function, so that it follows the network.
var bound atomic.Pointer[func() int]

// SetInterface makes every socket opened from now on, but one to an
// address of this machine, go out of the interface that index names, as
// it says at the time; nil, none. It is for systems without marks.
func SetInterface(index func() int) {
	if index == nil {
		bound.Store(nil)
		return
	}
	bound.Store(&index)
}

// boundTo returns the index of the interface a socket to address goes out
// of; zero for none.
func boundTo(address string) int {
	f := bound.Load()
	if f == nil {
		return 0
	}
	if ap, err := netip.ParseAddrPort(address); err == nil && (ap.Addr().IsLoopback() || ap.Addr().Unmap().IsLoopback()) {
		return 0
	}
	return (*f)()
}

// Dialer returns a dialer whose sockets carry the mark.
func Dialer() *net.Dialer { return &net.Dialer{Control: control} }

// DialUDP opens a datagram socket connected to addr.
func DialUDP(ctx context.Context, addr netip.AddrPort) (*net.UDPConn, error) {
	conn, err := Dialer().DialContext(ctx, "udp", addr.String())
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

// ListenUDP opens a datagram socket that is not connected, on any address
// and a port the system picks. The network is "udp", "udp4" or "udp6".
func ListenUDP(ctx context.Context, network string) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: control}
	conn, err := lc.ListenPacket(ctx, network, ":0")
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}
