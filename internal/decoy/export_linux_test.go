// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"context"
	"net"
	"time"
)

// The tests that make TLS stand outside the package: what makes it here,
// carrier, stands on this one.
var (
	Send  = send
	Again = again
	Recut = recut
)

// ReachOf is how what is measured with d is dialled: to addr, through ttl routers at the most.
func ReachOf(d *net.Dialer, network, addr string) func(ctx context.Context, ttl int) (net.Conn, error) {
	return reachOf(d, network, addr)
}

// DistanceWith is how far a server is by the connections dial makes.
func DistanceWith(ctx context.Context, trip time.Duration, dial func(ctx context.Context, ttl int) (net.Conn, error)) (int, error) {
	return reach(dial).distance(ctx, trip)
}
