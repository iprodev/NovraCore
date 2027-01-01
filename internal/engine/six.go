// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundns"
)

// The tunnel's device takes IPv6 whatever the network under it has, as the server may reach what
// that network does not. What the rules send directly goes out on that network, though, and over
// IPv6 from one that has none it reaches nothing. An application would hear so at once, and use
// IPv4, were it not that a connection is taken here first where a rule goes by names, to see which
// it wants: one that tries IPv6 first, as many do, finds a site that takes its connection and then
// closes it. So a site that goes directly has no IPv6 address on such a network (inVain); and one
// whose IPv6 address an application has all the same, from a resolver of its own or from the network
// the device was on before, is reached at its IPv4 addresses, by the name it is asked for (overIPv4).

// hasIPv6 is sockmark.HasIPv6 (a variable for tests).
var hasIPv6 = sockmark.HasIPv6

// ownIPv6 says whether the network the device is on has IPv6, for what goes beside the tunnel. The
// device may be on another a moment later, so the system is asked as often as for the network's
// resolvers (networkEvery).
type ownIPv6 struct {
	mu    sync.Mutex
	asked time.Time // the system was, by the clock on the wall
	has   bool
}

func (o *ownIPv6) now() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := time.Now().Round(0); now.Sub(o.asked).Abs() >= networkEvery {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		o.asked, o.has = now, hasIPv6(ctx)
	}
	return o.has
}

// inVain reports whether an application would look for name in vain at addrs, IPv6 addresses it has:
// the rules send a connection to one of them directly, and the network the device is on has no IPv6.
// One on the local network is no matter of whether it has.
func (r *routed) inVain(name string, addrs []netip.Addr) bool {
	return slices.ContainsFunc(addrs, func(a netip.Addr) bool {
		return sockmark.Global6(a) && r.router.RouteNamed("tcp", transport.AddressFromAddrPort(netip.AddrPortFrom(a, 443)), name).Action == router.Direct
	}) && !r.six.now()
}

// overIPv4 is where q, which the rules send directly to an IPv6 address, goes on a network without
// IPv6: to the IPv4 addresses of the site the application was seen to want there, each as the rules
// say of it. None where the network has IPv6, or where it was seen to want none.
func (r *routed) overIPv4(ctx context.Context, q router.Query) (to []router.Query) {
	ip, ok := q.Dst.IP()
	if !ok || !sockmark.Global6(ip) || r.six == nil || r.six.now() {
		return nil
	}
	named, ok := byName(q)
	if !ok {
		return nil
	}
	addrs, _, err := (&lookups{clients: []carrierClient{r.own}}).ask(ctx, named.Dst.Host(), dnsmessage.TypeA)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		q.Dst = transport.AddressFromAddrPort(netip.AddrPortFrom(a, q.Dst.Port()))
		to = append(to, q)
	}
	if len(to) > 0 {
		r.log.Debug("an IPv6 address on a network without IPv6: the site is reached over IPv4", "name", q.Name)
	}
	return to
}

// deviceResolver asks the resolver of the tunnel's device, as an application does.
type deviceResolver struct{ dns *tundns.Resolver }

func (d deviceResolver) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	if response := d.dns.Exchange(ctx, query, false); response != nil {
		return response, 0, nil
	}
	return nil, 0, errors.New("no answer")
}
