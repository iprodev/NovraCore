// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"net/netip"
	"testing"
)

// An address of the internet's own is IPv6; one that stands for an IPv4 address, or
// is a home network's, is not.
func TestGlobal6(t *testing.T) {
	for text, want := range map[string]bool{
		"2001:db8::1":        true,
		"2606:4700::1111":    true,
		"192.0.2.1":          false,
		"::ffff:192.0.2.1":   false,
		"fe80::1":            false,
		"fd00::1":            false,
		"::1":                false,
		"2001:0:1:2:3:4:5:6": false, // Teredo
		"2002:c000:201::1":   false, // 6to4
		"64:ff9b::c000:201":  false, // NAT64
	} {
		if got := Global6(netip.MustParseAddr(text)); got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}
