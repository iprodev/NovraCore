// SPDX-License-Identifier: AGPL-3.0-or-later

package mobile

import (
	"net/netip"
	"testing"

	"github.com/iprodev/novracore/internal/ingress"
)

// The phone's device and resolver are in what the tunnel refuses to carry
// as the device's own: else Android's asking the resolver over TLS goes
// through the tunnel to be tried far away.
func TestTheDevicesOwnNetworks(t *testing.T) {
	for _, a := range []string{netip.MustParsePrefix(tunAddress4).Addr().String(), netip.MustParsePrefix(tunAddress6).Addr().String(), tunResolver} {
		addr := netip.MustParseAddr(a)
		found := false
		for _, p := range ingress.Own {
			found = found || p.Contains(addr)
		}
		if !found {
			t.Errorf("%s is not among the device's own networks", a)
		}
	}
}
