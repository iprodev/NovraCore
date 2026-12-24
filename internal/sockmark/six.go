// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"net/netip"
)

// HasIPv6 reports whether the device would reach the internet over IPv6 from an
// address of its own there, beside the tunnel. Nothing is sent.
func HasIPv6(ctx context.Context) bool {
	conn, err := Dialer().DialContext(ctx, "udp6", "[2606:4700:4700::1111]:443")
	if err != nil {
		return false
	}
	defer conn.Close()
	from, err := netip.ParseAddrPort(conn.LocalAddr().String())
	return err == nil && Global6(from.Addr())
}

var (
	teredo = netip.MustParsePrefix("2001::/32")
	sixTo4 = netip.MustParsePrefix("2002::/16")
	nat64  = netip.MustParsePrefix("64:ff9b::/96")
)

// Global6 reports whether a is an IPv6 address the internet knows, and not one
// that stands for an IPv4 address, through a relay.
func Global6(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.IsGlobalUnicast() && !a.IsPrivate() && !teredo.Contains(a) && !sixTo4.Contains(a) && !nat64.Contains(a)
}
