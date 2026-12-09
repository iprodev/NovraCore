// SPDX-License-Identifier: AGPL-3.0-or-later

package platform

import (
	"net/netip"
	"testing"
)

func TestNetworkOf(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.57":         "192.168.1.0/24",
		"10.44.7.200":          "10.44.7.0/24",
		"100.72.1.9":           "100.72.1.0/24",
		"::ffff:192.168.1.57":  "192.168.1.0/24",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"127.0.0.1":            "",
		"::1":                  "",
		"0.0.0.0":              "",
	} {
		if got := networkOf(netip.MustParseAddr(in)); got != want {
			t.Errorf("networkOf(%s) = %q, want %q", in, got, want)
		}
	}
	if got := networkOf(netip.Addr{}); got != "" {
		t.Errorf("no address is on %q", got)
	}
	// Whatever this machine is on, asking is cheap, sends nothing and
	// gives the same answer twice.
	if a, b := NetworkID(), NetworkID(); a != b {
		t.Errorf("asked twice: %q and %q", a, b)
	}
}
