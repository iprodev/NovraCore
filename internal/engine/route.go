// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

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
	// others are the chains of other profiles the rules name; connected
	// is the ID of the profile tunnel is the chain of.
	others    *others
	connected string
	direct    carrier.Direct
	log       *slog.Logger
	c         *routeCounters
	// lookup, if set, looks a name up through the tunnel: for a name an
	// application found on the local network (falseAddress).
	lookup func(ctx context.Context, name string) ([]netip.Addr, error)

	// falses is what was found of such addresses, by network; network is
	// the one the device is on.
	falses  *falsehoods
	network func() string
	// keepFalse, if set, keeps the false addresses between runs.
	keepFalse func()

	// ways are where the QUIC connections of applications go, for those that go
	// on in another flow (dialPacket).
	ways *router.Ways[quicWay]

	// six, if set, says whether the network the device is on has IPv6, and own asks the resolver of
	// the tunnel's device: for what applications send to an IPv6 address (six.go).
	six *ownIPv6
	own deviceResolver
}

// quicWay is where a QUIC connection goes: directly, or through the chain of a
// profile, "" for the connected one.
type quicWay struct {
	action   router.Action
	outbound string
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
	return r.dialPacket(ctx, router.Query{Network: "udp", Dst: dst}, false)
}

// tunnelFor returns the chain a decision sends a destination through: the
// connected profile's, or another's.
func (r *routed) tunnelFor(ctx context.Context, d router.Decision) (*outbound, error) {
	if d.Outbound == "" || d.Outbound == r.connected {
		return r.tunnel, nil
	}
	return r.others.get(ctx, d.Outbound)
}

func (r *routed) dialStream(ctx context.Context, q router.Query) (net.Conn, error) {
	if err := notForGuests(ctx, q.Dst); err != nil {
		return nil, err
	}
	if madeUp(q.Dst) {
		named, ok := byName(q)
		switch {
		case ok:
			r.log.Debug("an address no one has, as another VPN gives in place of a site's: the site is reached by its name", "dst", q.Dst.String(), "name", q.Name)
			q = named
		case !r.sendsDirectly(ctx, q):
			return nil, errMadeUp
		}
	}
	d := r.decide(ctx, q)
	switch d.Action {
	case router.Block:
		r.c.blocked.Add(1)
		return nil, errBlocked
	case router.Direct:
		if name := r.falseAddress(ctx, q); name != "" {
			dst, err := transport.ParseAddress(net.JoinHostPort(name, strconv.Itoa(int(q.Dst.Port()))))
			if err == nil {
				return r.tunnel.DialStream(ctx, dst)
			}
		}
		if to := r.overIPv4(ctx, q); len(to) > 0 {
			return dialFirst(ctx, to, r.dialStream)
		}
		conn, err := r.direct.DialStream(ctx, q.Dst)
		if err != nil {
			return nil, err
		}
		r.c.direct.Add(1)
		return conn, nil
	}
	out, err := r.tunnelFor(ctx, d)
	if err != nil {
		return nil, err
	}
	if r.toIPv6(q) {
		return r.dialSix(ctx, out, q)
	}
	return out.DialStream(ctx, q.Dst)
}

// dialFirst opens a stream to the first of to that is reached. Each has a share of the time there is
// for it, so that one that is silent leaves the next some.
func dialFirst(ctx context.Context, to []router.Query, dial func(context.Context, router.Query) (net.Conn, error)) (conn net.Conn, err error) {
	for i, q := range to {
		share, cancel := ctx, func() {}
		if end, ok := ctx.Deadline(); ok {
			share, cancel = context.WithTimeout(ctx, time.Until(end)/time.Duration(len(to)-i))
		}
		conn, err = dial(share, q)
		cancel()
		if err == nil || ctx.Err() != nil {
			break
		}
	}
	return conn, err
}

// errWhichWay is what a QUIC connection gets that goes on in another flow, to where
// some go one way and some another.
var errWhichWay = errors.New("a QUIC connection goes on, and which way it went is not known")

// dialPacket opens a datagram socket for q. goesOn says that its flow begins in the
// middle of a QUIC connection, as far as can be told (ingress.Seen): that one goes the
// way the connections to the same address and port take, or took a short while ago,
// and stays on the port it had where some went one way and some another.
//
// A flow of QUIC that the rules refuse, or send to another profile that cannot be
// reached, is refused for a while (ingress.Refused): its application's next datagram
// would begin it anew, without the whole name perhaps, and that would go by its
// address.
func (r *routed) dialPacket(ctx context.Context, q router.Query, goesOn bool) (net.PacketConn, error) {
	if err := notForGuests(ctx, q.Dst); err != nil {
		return nil, err
	}
	if r.falsePacket(q.Dst) {
		return nil, errFalseAddress
	}
	ip, isAddr := q.Dst.IP()
	at := netip.AddrPortFrom(ip.Unmap(), q.Dst.Port())
	quic := isAddr && q.Protocol == "quic" && r.ways != nil
	var d router.Decision
	if goesOn && isAddr && r.ways != nil {
		switch way, different := r.ways.Of("", at); different {
		case 0:
			d = r.decide(ctx, q)
		case 1:
			quic, d = true, router.Decision{Action: way.action, Outbound: way.outbound, Why: "the connection's former flow"}
			r.log.Debug("routed", "network", q.Network, "dst", q.Dst.String(), "action", string(d.Action), "outbound", d.Outbound, "by", d.Why)
		default:
			return nil, &ingress.Refused{Err: errWhichWay, Quiet: true}
		}
	} else {
		d = r.decide(ctx, q)
	}
	conn, err := r.openPacket(ctx, q.Dst, d)
	if !quic {
		return conn, err
	}
	if d.Outbound == r.connected {
		d.Outbound = ""
	}
	if err != nil {
		if d.Action == router.Block || d.Outbound != "" {
			err = &ingress.Refused{Err: err}
		}
		return nil, err
	}
	return &quicFlow{conn, r.ways.Took("", at, quicWay{d.Action, d.Outbound})}, nil
}

// openPacket opens a datagram socket to dst as was decided.
func (r *routed) openPacket(ctx context.Context, dst transport.Address, d router.Decision) (net.PacketConn, error) {
	switch d.Action {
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
	out, err := r.tunnelFor(ctx, d)
	if err != nil {
		return nil, err
	}
	return out.DialPacket(ctx, dst)
}

// quicFlow is the socket of a flow of QUIC, and tells when it is over.
type quicFlow struct {
	net.PacketConn
	over func()
}

func (f *quicFlow) Close() error {
	f.over()
	return f.PacketConn.Close()
}

// WaitDatagram implements transport.DatagramWaiter.
func (f *quicFlow) WaitDatagram() error { return transport.WaitDatagram(f.PacketConn) }

// tunDialer is the routed dialer as a tunnel device's ingress asks for it:
// with what the application was seen to want and to speak, where the rules
// ask for either.
type tunDialer struct {
	*routed
	// noIPv6 refuses every IPv6 destination (TUNSettings.IPv4Only).
	noIPv6 bool
}

// errNoIPv6 is what an IPv6 destination gets with IPv4 only.
var errNoIPv6 = &transport.DialError{Code: transport.DialNetworkUnreachable, Err: errors.New("IPv4 only: no IPv6 through the tunnel")}

// v6 reports whether dst is an IPv6 address.
func (t tunDialer) v6(dst transport.Address) bool {
	ip, ok := dst.IP()
	return t.noIPv6 && ok && ip.Unmap().Is6()
}

// Sniffs reports whether any rule fits destinations by name or by
// protocol.
func (t tunDialer) Sniffs() bool { return t.router.Sniffs() }

// Names reports whether any rule fits destinations by name.
func (t tunDialer) Names() bool { return t.router.Names() }

// NameOnly reports whether dst is an address that VPNs make up for sites.
func (t tunDialer) NameOnly(dst transport.Address) bool { return madeUp(dst) }

// DialStream opens a stream to dst, of which seen says what the
// application wants and speaks, the way the rules say.
func (t tunDialer) DialStream(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.Conn, error) {
	if t.v6(dst) && !madeUp(dst) {
		return nil, errNoIPv6
	}
	return t.dialStream(ctx, router.Query{Network: "tcp", Dst: dst, Name: seen.Name, Protocol: seen.Protocol})
}

// RefusesPacket says whether datagrams to dst go nowhere: an IPv6
// destination with IPv4 only, or an address known to be false, or made up.
func (t tunDialer) RefusesPacket(dst transport.Address) bool {
	return t.v6(dst) || t.falsePacket(dst)
}

// DialPacket opens a datagram socket to dst the way the rules say.
func (t tunDialer) DialPacket(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.PacketConn, error) {
	if t.v6(dst) {
		return nil, errNoIPv6
	}
	return t.dialPacket(ctx, router.Query{Network: "udp", Dst: dst, Name: seen.Name, Protocol: seen.Protocol}, seen.GoesOn)
}
