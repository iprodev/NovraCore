// SPDX-License-Identifier: AGPL-3.0-or-later

package resolverlists

import (
	"net/netip"
	"testing"
)

func TestInIran(t *testing.T) {
	for addr, want := range map[string]bool{"2.189.44.44": true, "217.218.155.155": true, "8.8.8.8": false, "192.168.1.1": false} {
		if got := InIran(netip.MustParseAddr(addr)); got != want {
			t.Errorf("InIran(%s) = %v", addr, got)
		}
	}
}
