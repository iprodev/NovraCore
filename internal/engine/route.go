// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

// errBlocked is what dialling gets for a destination the rules refuse.
var errBlocked = &transport.DialError{Code: transport.DialNotAllowed, Err: errors.New("refused by the routing rules")}

// routed is what a session's ingress dials through. The router is asked
// what happens to each destination: it is reached through the tunnel,
// directly from this device's own network, or not at all.
//
// What is reached directly does not wait for the tunnel: it works while
// the engine is still connecting, or connecting again.
type routed struct {
	router *router.Router // nil: everything through the tunnel
	tunnel *outbound
	direct carrier.Direct
	log    *slog.Logger
	c      *routeCounters
}

// routeCounters count what did not go through the tunnel.
type routeCounters struct {
	direct, blocked atomic.Uint64
}

func (c *routeCounters) reset() {
	c.direct.Store(0)
	c.blocked.Store(0)
}

func (r *routed) decide(network string, dst transport.Address) router.Action {
	d := r.router.Route(network, dst)
	if d.Action != router.Tunnel {
		r.log.Debug("routed", "network", network, "dst", dst.String(), "action", string(d.Action), "by", d.Why)
	}
	return d.Action
}

// DialStream opens a stream to dst the way the rules say.
func (r *routed) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return r.dial(ctx, r.decide("tcp", dst), dst)
}

// dial opens a stream to dst the way action says.
func (r *routed) dial(ctx context.Context, action router.Action, dst transport.Address) (net.Conn, error) {
	switch action {
	case router.Block:
		r.c.blocked.Add(1)
		return nil, errBlocked
	case router.Direct:
		conn, err := r.direct.DialStream(ctx, dst)
		if err != nil {
			return nil, err
		}
		r.c.direct.Add(1)
		return conn, nil
	}
	return r.tunnel.DialStream(ctx, dst)
}

// tunDialer is the routed dialer as a tunnel device's ingress asks for it:
// with the name the application wants, where the rules ask for names.
type tunDialer struct{ *routed }

// Names reports whether any rule fits destinations by name.
func (t tunDialer) Names() bool { return t.router.Names() }

// DialStream opens a stream to dst, which the application called name if
// it called it anything, the way the rules say.
func (t tunDialer) DialStream(ctx context.Context, dst transport.Address, name string) (net.Conn, error) {
	d := t.router.RouteNamed("tcp", dst, name)
	if d.Action != router.Tunnel {
		t.log.Debug("routed", "network", "tcp", "dst", dst.String(), "name", name, "action", string(d.Action), "by", d.Why)
	}
	return t.dial(ctx, d.Action, dst)
}

// DialPacket opens a datagram socket to dst the way the rules say.
func (r *routed) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	switch r.decide("udp", dst) {
	case router.Block:
		r.c.blocked.Add(1)
		return nil, errBlocked
	case router.Direct:
		conn, err := r.direct.DialPacket(ctx, dst)
		if err != nil {
			return nil, err
		}
		r.c.direct.Add(1)
		return conn, nil
	}
	return r.tunnel.DialPacket(ctx, dst)
}
