// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/ingress"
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
	r := &routed{router: rules, log: slog.New(slog.DiscardHandler), c: &routeCounters{}, falses: &falsehoods{}, network: func() string { return "mobile 432-35" },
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

// What was found of an address is kept by network, over connections and
// between runs. An address false for two sites is false for every name
// there, with nothing looked up, and datagrams to it are refused, but for
// what is asked of the local network itself. Not on another network, nor
// where the two sites are one server, nor for a name the rules send
// directly.
func TestFalseAddressesAreKept(t *testing.T) {
	rules, err := router.New(router.Config{Rules: []router.Rule{
		{List: []string{"private"}, Action: router.Direct},
		{DomainSuffix: []string{"example.ir"}, Action: router.Direct},
	}})
	if err != nil {
		t.Fatal(err)
	}
	answers := map[string][]netip.Addr{
		"www.example.com": {netip.MustParseAddr("203.0.113.1")},
		"api.example.com": {netip.MustParseAddr("203.0.113.2")},
		"www.example.net": {netip.MustParseAddr("203.0.113.3")},
		"one.example.com": {netip.MustParseAddr("203.0.113.9")},
		"two.example.net": {netip.MustParseAddr("203.0.113.9")},
		"nas.example.org": {netip.MustParseAddr("192.168.1.5")},
	}
	mem := &keptMemory{}
	asked, answering, network := 0, true, "mobile 432-35"
	connect := func(e *Engine) tunDialer {
		return tunDialer{routed: &routed{router: rules, tunnel: newOutbound(), log: slog.New(slog.DiscardHandler), c: &routeCounters{}, falses: &e.falses, network: func() string { return network }, keepFalse: e.keepFalse,
			lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
				asked++
				if a, ok := answers[name]; ok && answering {
					return a, nil
				}
				return nil, errors.New("no answer")
			}}}
	}
	at := func(s string) transport.Address { return mustAddress(t, s) }
	reached := func(d tunDialer, name, addr string) string {
		return d.falseAddress(context.Background(), router.Query{Network: "tcp", Dst: at(addr + ":443"), Name: name, Protocol: "tls"})
	}
	e := New(Config{Memory: mem})
	d := connect(e)
	const poisoned, nas = "10.10.34.36", "192.168.1.5"

	// Two names of one site: false for each, not for all.
	reached(d, "www.example.com", poisoned)
	reached(d, "api.example.com", poisoned)
	if d.RefusesPacket(at(poisoned + ":443")) {
		t.Error("datagrams are refused after two names of one site")
	}
	// Connected again, while no name is answered: known still.
	answering = false
	d = connect(e)
	if got := reached(d, "www.example.com", poisoned); got != "www.example.com" {
		t.Errorf("after connecting again: %q", got)
	}
	if got := reached(d, "www.example.net", poisoned); got != "" {
		t.Errorf("a name not known, while none is answered: %q", got)
	}
	// Another site: false for every name.
	answering = true
	reached(d, "www.example.net", poisoned)
	answering = false
	before := asked
	if got := reached(d, "never.example.org", poisoned); got != "never.example.org" || asked != before {
		t.Errorf("another name: %q, looked up %d times", got, asked-before)
	}
	if got := reached(d, "shop.example.ir", poisoned); got != "" {
		t.Errorf("a name the rules send directly: %q", got)
	}
	if !d.RefusesPacket(at(poisoned+":443")) || !d.RefusesPacket(at(poisoned+":19302")) || d.RefusesPacket(at(poisoned+":1900")) || d.RefusesPacket(at(nas+":443")) {
		t.Error("which datagrams are refused")
	}
	if _, err := d.DialPacket(context.Background(), at(poisoned+":443"), ingress.Seen{}); transport.CodeOf(err) != transport.DialConnectionRefused {
		t.Errorf("a datagram socket to it: %v", err)
	}
	// Another network, and back.
	network = "home"
	if d.RefusesPacket(at(poisoned+":443")) || reached(d, "never.example.org", poisoned) != "" {
		t.Error("false on another network too")
	}
	network = "mobile 432-35"

	// The next run knows it, and no site is in what was kept.
	e = New(Config{Memory: mem})
	e.recallFalse()
	d = connect(e)
	if got := reached(d, "never.example.org", poisoned); got != "never.example.org" || !d.RefusesPacket(at(poisoned+":443")) {
		t.Errorf("in the next run: %q", got)
	}
	if raw := string(mem.Kept(falseName)); strings.Contains(raw, "example") || !strings.Contains(raw, poisoned) {
		t.Errorf("kept: %s", raw)
	}

	// A server in the house with two sites, both at one address outside.
	answering = true
	reached(d, "one.example.com", nas)
	reached(d, "two.example.net", nas)
	if d.RefusesPacket(at(nas + ":443")) {
		t.Error("a server in the house with two sites is taken for a false address")
	}
	// Something is at an address after all: nothing is false there.
	if got := reached(d, "nas.example.org", nas); got != "" {
		t.Errorf("a server in the house: %q", got)
	}
}
