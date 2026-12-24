// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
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
			if !sockmark.Global6(a) {
				continue
			}
			if at, err := cdnAddress(a.String(), server.Port()); err == nil {
				return []transport.Address{at}
			}
		}
		return nil
	}
}

// hasIPv6 is sockmark.HasIPv6 (a variable for tests).
var hasIPv6 = sockmark.HasIPv6
