// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"net/netip"
	"time"

	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
)

// A network that stops connections to a CDN by the names they show may do so
// over IPv4 alone. So where the device has IPv6 of its own the CDN's IPv6
// addresses are tried ahead of its others: what a system does by itself for a
// name with both, but not for one it was given an IPv4 address of.

// sixWait is how long the CDN's IPv6 addresses are waited for.
const sixWait = 500 * time.Millisecond

// cdnSix is what looks up the IPv6 address of host, for the port of server: one
// alone, the others being the same places.
func cdnSix(r *names.Resolver, host string, server transport.Address) func(context.Context) []transport.Address {
	if _, ok := server.IP(); !ok {
		host = server.Host()
	}
	return func(ctx context.Context) []transport.Address {
		if host == "" || !hasIPv6(ctx) {
			return nil
		}
		ctx, cancel := context.WithTimeout(ctx, sixWait)
		defer cancel()
		addrs, err := r.Lookup(ctx, host)
		if err != nil {
			return nil
		}
		for _, a := range addrs {
			if !global6(a) {
				continue
			}
			if at, err := cdnAddress(a.String(), server.Port()); err == nil {
				return []transport.Address{at}
			}
		}
		return nil
	}
}

// hasIPv6 reports whether the device would reach the internet over IPv6 from an
// address of its own there, beside the tunnel (a variable for tests). Nothing is
// sent.
var hasIPv6 = func(ctx context.Context) bool {
	conn, err := sockmark.Dialer().DialContext(ctx, "udp6", "[2606:4700:4700::1111]:443")
	if err != nil {
		return false
	}
	defer conn.Close()
	from, err := netip.ParseAddrPort(conn.LocalAddr().String())
	return err == nil && global6(from.Addr())
}

var (
	teredo = netip.MustParsePrefix("2001::/32")
	sixTo4 = netip.MustParsePrefix("2002::/16")
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
)

// global6 reports whether a is an IPv6 address the internet knows, and not one
// that stands for an IPv4 address, through a relay.
func global6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && !a.IsPrivate() && !teredo.Contains(a) && !sixTo4.Contains(a) && !nat64.Contains(a)
}
