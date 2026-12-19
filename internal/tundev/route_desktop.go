// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin || windows

package tundev

import (
	"net/netip"
	"sync"
	"time"
)

// halves are the two routes that together cover every address of a
// family, each narrower than a default route, so that they win over it.
var halves = map[bool][]netip.Prefix{
	false: {netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1")},
	true:  {netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1")},
}

// peer is the device's other address: where the system is told its
// resolver is, so that every name is asked through the device.
func peer(addr netip.Prefix) netip.Addr { return addr.Addr().Next() }

// outward follows the interface the system's default route goes out of,
// asking the system at most once in a while: a socket is bound to it as
// it is opened (sockmark), and the network may change under the tunnel.
type outward struct {
	find func() int
	mu   sync.Mutex
	at   time.Time
	last int
}

// refresh asks the system again now.
func (o *outward) refresh() int {
	o.mu.Lock()
	o.at = time.Time{}
	o.mu.Unlock()
	return o.index()
}

func (o *outward) index() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	if time.Since(o.at) < 2*time.Second && o.last != 0 {
		return o.last
	}
	if i := o.find(); i != 0 {
		o.last = i
	}
	o.at = time.Now()
	return o.last
}
