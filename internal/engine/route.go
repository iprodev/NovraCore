// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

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

	mu      sync.Mutex
	verdict map[string]falseVerdict
}

// falseVerdict is what was found of a name given an address on the local
// network: whether that address is false, until when that is kept.
type falseVerdict struct {
	false bool
	until time.Time
}

// How long a verdict on a name's address is kept, and how long looking
// the name up may take.
const (
	falseKept   = 10 * time.Minute
	falseLookup = 3 * time.Second
)

// falseAddress returns the name to reach instead of q's destination, where
// that is an address of the local network an application was given for a
// name the internet knows elsewhere: as networks that hide sites answer
// for them, and as applications keep from before the tunnel was up. The
// rules reach the local network directly; the site, by its name, they send
// through the tunnel. The name is looked up through the tunnel first: a
// name whose own address is on the local network (a router's, a media
// server's) stays where it is. "" for any other destination.
func (r *routed) falseAddress(ctx context.Context, q router.Query) string {
	if q.Name == "" || r.lookup == nil {
		return ""
	}
	ip, ok := q.Dst.IP()
	if !ok || !ip.Unmap().IsPrivate() {
		return ""
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") {
		return ""
	}
	if _, icann := publicsuffix.PublicSuffix(name); !icann {
		return ""
	}
	byName, err := transport.ParseAddress(net.JoinHostPort(name, strconv.Itoa(int(q.Dst.Port()))))
	if err != nil {
		return ""
	}
	if d := r.router.Decide(ctx, router.Query{Network: q.Network, Dst: byName, Protocol: q.Protocol}); d.Action != router.Tunnel || d.Outbound != "" {
		return ""
	}
	key := name + " " + ip.String()
	now := time.Now()
	r.mu.Lock()
	v, ok := r.verdict[key]
	r.mu.Unlock()
	if !ok || now.After(v.until) {
		lctx, cancel := context.WithTimeout(ctx, falseLookup)
		addrs, err := r.lookup(lctx, name)
		cancel()
		if err != nil || len(addrs) == 0 {
			// Not known: as the application asks.
			return ""
		}
		v = falseVerdict{false: !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap().IsPrivate() }), until: now.Add(falseKept)}
		r.mu.Lock()
		if r.verdict == nil || len(r.verdict) >= 1024 {
			r.verdict = map[string]falseVerdict{}
		}
		r.verdict[key] = v
		r.mu.Unlock()
		if v.false {
			r.log.Info("an application was given an address on the local network for a site the internet knows elsewhere, as some networks answer for sites they hide: it goes through the tunnel by its name",
				"name", name, "address", ip.String())
		}
	}
	if !v.false {
		return ""
	}
	return name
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

// tunnelFor returns the chain a decision sends a destination through: the
// connected profile's, or another's.
func (r *routed) tunnelFor(ctx context.Context, d router.Decision) (*outbound, error) {
	if d.Outbound == "" || d.Outbound == r.connected {
		return r.tunnel, nil
	}
	return r.others.get(ctx, d.Outbound)
}

func (r *routed) dialStream(ctx context.Context, q router.Query) (net.Conn, error) {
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
	return out.DialStream(ctx, q.Dst)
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
	out, err := r.tunnelFor(ctx, d)
	if err != nil {
		return nil, err
	}
	return out.DialPacket(ctx, q.Dst)
}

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

// DialStream opens a stream to dst, of which seen says what the
// application wants and speaks, the way the rules say.
func (t tunDialer) DialStream(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.Conn, error) {
	if t.v6(dst) {
		return nil, errNoIPv6
	}
	return t.dialStream(ctx, router.Query{Network: "tcp", Dst: dst, Name: seen.Name, Protocol: seen.Protocol})
}

// DialPacket opens a datagram socket to dst the way the rules say.
func (t tunDialer) DialPacket(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.PacketConn, error) {
	if t.v6(dst) {
		return nil, errNoIPv6
	}
	return t.dialPacket(ctx, router.Query{Network: "udp", Dst: dst, Protocol: seen.Protocol})
}
