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
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"

	"github.com/iprodev/novracore/internal/wire"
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

// Dialer returns a dialer whose sockets carry the mark. Those over TCP are counted in the
// wire.Meter of the context they are made in, as they begin; and are Sparing's, where it is
// that.
func Dialer() *net.Dialer {
	return &net.Dialer{Control: control, ControlContext: func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if err := shunned(ctx, address); err != nil {
			return err
		}
		if err := control(network, address, c); err != nil || !strings.HasPrefix(network, "tcp") {
			return err
		}
		wire.Begins(ctx)
		if isSparing(ctx) {
			spare(c, true)
		}
		return nil
	}}
}

type shunning struct{}

// ErrShunned is a connection that Shunning's function forbids.
var ErrShunned = errors.New("no connection is made to this address for who asks")

// Shunning is ctx for connections that are not to be made to an address of which off is true,
// be it named as it is or found for a name.
func Shunning(ctx context.Context, off func(netip.Addr) bool) context.Context {
	return context.WithValue(ctx, shunning{}, off)
}

func shunned(ctx context.Context, address string) error {
	off, _ := ctx.Value(shunning{}).(func(netip.Addr) bool)
	if off == nil {
		return nil
	}
	if to, err := netip.ParseAddrPort(address); err != nil || off(to.Addr().Unmap().WithZone("")) {
		return ErrShunned
	}
	return nil
}

type sparing struct{}

// Sparing is ctx for making connections over TCP in that are to take few packets, as the
// network stops each after few: what comes on one is not acknowledged packet by packet, where
// the system can be told so (Linux).
func Sparing(ctx context.Context) context.Context { return context.WithValue(ctx, sparing{}, true) }

func isSparing(ctx context.Context) bool {
	yes, _ := ctx.Value(sparing{}).(bool)
	return yes
}

// SpareNoMore has the connections over TCP noted in m, made as Sparing's, be as any are from
// here on: one that is to carry on does so faster with more of what comes acknowledged at
// once.
func SpareNoMore(m *wire.Meter) { m.EachTCP(func(c syscall.RawConn) { spare(c, false) }) }

// Spare is said of a connection that was made in ctx: once it is there some systems forget
// what was said of it before.
func Spare(ctx context.Context, conn net.Conn) {
	if !isSparing(ctx) {
		return
	}
	if sc, ok := conn.(syscall.Conn); ok {
		if raw, err := sc.SyscallConn(); err == nil {
			spare(raw, true)
		}
	}
}

// DialUDP opens a datagram socket connected to addr: from the next of the device's ports in its
// turn, where ctx is InTurn's.
func DialUDP(ctx context.Context, addr netip.AddrPort) (*net.UDPConn, error) {
	conn, err := DialOverUDP(ctx, func(d *net.Dialer) (net.Conn, error) { return d.DialContext(ctx, "udp", addr.String()) })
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
