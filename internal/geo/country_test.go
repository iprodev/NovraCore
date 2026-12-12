// SPDX-License-Identifier: AGPL-3.0-or-later

package geo

import (
	"net/netip"
	"testing"
)

func TestCountries(t *testing.T) {
	data := WriteIPs([]string{"ir", "de", "private", "cn"}, map[string][]netip.Prefix{
		"ir":      {netip.MustParsePrefix("5.200.0.0/16"), netip.MustParsePrefix("2a01:5ec0::/29")},
		"de":      {netip.MustParsePrefix("5.0.0.0/8")},
		"private": {netip.MustParsePrefix("10.0.0.0/8")},
		"cn":      {netip.MustParsePrefix("1.0.1.0/24")},
	})
	c, err := NewCountries(data)
	if err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{
		"5.200.10.1":       "IR", // inside a block inside another
		"5.201.0.1":        "DE",
		"5.255.255.255":    "DE",
		"1.0.1.200":        "CN",
		"1.0.2.1":          "",
		"10.1.2.3":         "", // not a country
		"2a01:5ec0::1":     "IR",
		"2a01:5ed0::1":     "",
		"::ffff:5.200.0.9": "IR",
	} {
		if got := c.Of(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %q, want %q", addr, got, want)
		}
	}
}

func TestCountriesBuiltIn(t *testing.T) {
	if testing.Short() {
		t.Skip("reads the lists that come with Novra")
	}
	data, _, err := Files{}.Read(KindIP)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCountries(data)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Of(netip.MustParseAddr("8.8.8.8")); got != "US" {
		t.Errorf("8.8.8.8: %q", got)
	}
	t.Logf("%d + %d blocks", len(c.v4), len(c.v6))
}
