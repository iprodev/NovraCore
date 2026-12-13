// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"testing"

	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

// An address of the local network an application was given for a site the
// internet knows elsewhere (as networks that hide sites answer) is taken
// for false, and the site reached by its name through the tunnel; a name
// whose own address is on the local network, a name of the local network,
// a name the rules send directly, and a name that cannot be looked up,
// stay as they are.
func TestFalseAddresses(t *testing.T) {
	rules, err := router.New(router.Config{Rules: []router.Rule{
		{List: []string{"private"}, Action: router.Direct},
		{DomainSuffix: []string{"example.ir"}, Action: router.Direct},
	}})
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string][]netip.Addr{
		"www.instagram.com": {netip.MustParseAddr("157.240.1.174")},
		"plex.example.com":  {netip.MustParseAddr("192.168.1.5")},
		"shop.example.ir":   {netip.MustParseAddr("185.1.1.1")},
	}
	asked := 0
	r := &routed{router: rules, log: slog.New(slog.DiscardHandler), c: &routeCounters{},
		lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			asked++
			if a, ok := answers[name]; ok {
				return a, nil
			}
			return nil, errors.New("no answer")
		}}
	poisoned, _ := transport.ParseAddress("10.10.34.36:443")
	public, _ := transport.ParseAddress("157.240.1.174:443")
	for _, tc := range []struct {
		name string
		dst  transport.Address
		want string
	}{
		{"www.instagram.com", poisoned, "www.instagram.com"},
		{"WWW.Instagram.com.", poisoned, "www.instagram.com"},
		{"plex.example.com", poisoned, ""},
		{"router.lan", poisoned, ""},
		{"shop.example.ir", poisoned, ""},
		{"nowhere.example.org", poisoned, ""},
		{"www.instagram.com", public, ""},
		{"", poisoned, ""},
	} {
		if got := r.falseAddress(context.Background(), router.Query{Network: "tcp", Dst: tc.dst, Name: tc.name, Protocol: "tls"}); got != tc.want {
			t.Errorf("%q at %s: %q, want %q", tc.name, tc.dst, got, tc.want)
		}
	}
	// What was found is kept: asked once more, nothing is looked up.
	before := asked
	r.falseAddress(context.Background(), router.Query{Network: "tcp", Dst: poisoned, Name: "www.instagram.com", Protocol: "tls"})
	if asked != before {
		t.Error("a name found false was looked up again")
	}
}
