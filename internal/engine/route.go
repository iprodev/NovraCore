// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/ingress"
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

func (r *routed) decide(ctx context.Context, q router.Query) router.Decision {
	d := r.router.Decide(ctx, q)
	if d.Action != router.Tunnel || d.Outbound != "" {
		r.log.Debug("routed", "network", q.Network, "dst", q.Dst.String(), "name", q.Name, "protocol", q.Protocol,
			"action", string(d.Action), "outbound", d.Outbound, "by", d.Why)
	}
	return d
}

// DialStream opens a stream to dst the way the rules say.
func (r *routed) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return r.dialStream(ctx, router.Query{Network: "tcp", Dst: dst})
}

// DialPacket opens a datagram socket to dst the way the rules say.
func (r *routed) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	return r.dialPacket(ctx, router.Query{Network: "udp", Dst: dst})
}

// tunnelFor returns the chain a decision sends a destination through.
func (r *routed) tunnelFor(d router.Decision) *outbound {
	// Other profiles' chains are not built yet: what the rules send
	// through one goes through the connected profile's.
	return r.tunnel
}

func (r *routed) dialStream(ctx context.Context, q router.Query) (net.Conn, error) {
	d := r.decide(ctx, q)
	switch d.Action {
	case router.Block:
		r.c.blocked.Add(1)
		return nil, errBlocked
	case router.Direct:
		conn, err := r.direct.DialStream(ctx, q.Dst)
		if err != nil {
			return nil, err
		}
		r.c.direct.Add(1)
		return conn, nil
	}
	return r.tunnelFor(d).DialStream(ctx, q.Dst)
}

func (r *routed) dialPacket(ctx context.Context, q router.Query) (net.PacketConn, error) {
	d := r.decide(ctx, q)
	switch d.Action {
	case router.Block:
		r.c.blocked.Add(1)
		return nil, errBlocked
	case router.Direct:
		conn, err := r.direct.DialPacket(ctx, q.Dst)
		if err != nil {
			return nil, err
		}
		r.c.direct.Add(1)
		return conn, nil
	}
	return r.tunnelFor(d).DialPacket(ctx, q.Dst)
}

// tunDialer is the routed dialer as a tunnel device's ingress asks for it:
// with what the application was seen to want and to speak, where the rules
// ask for either.
type tunDialer struct{ *routed }

// Sniffs reports whether any rule fits destinations by name or by
// protocol.
func (t tunDialer) Sniffs() bool { return t.router.Sniffs() }

// DialStream opens a stream to dst, of which seen says what the
// application wants and speaks, the way the rules say.
func (t tunDialer) DialStream(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.Conn, error) {
	return t.dialStream(ctx, router.Query{Network: "tcp", Dst: dst, Name: seen.Name, Protocol: seen.Protocol})
}

// DialPacket opens a datagram socket to dst the way the rules say.
func (t tunDialer) DialPacket(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.PacketConn, error) {
	return t.dialPacket(ctx, router.Query{Network: "udp", Dst: dst, Protocol: seen.Protocol})
}
