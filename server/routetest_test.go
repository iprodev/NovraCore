// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"testing"

	"github.com/iprodev/novracore/internal/router"
)

// Where a destination goes: by the server's routing, or by one not saved
// yet.
func TestTheRouteTester(t *testing.T) {
	ts := startServer(t, nil)
	var res RouteResult
	if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: "chatgpt.com"}, &res); err != nil || res.Outbound != OutboundDirect || res.Why != "default" {
		t.Fatalf("a new server's routing: %+v %v", res, err)
	}
	if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: "chatgpt.com", Routing: &Routing{}}, &res); err != nil || res.Outbound != OutboundDirect || res.Why != "no routing" {
		t.Fatalf("no routing: %+v %v", res, err)
	}
	socks := Outbound{Tag: "lightwarp", Type: OutboundSOCKS5, Servers: []string{"127.0.0.1:40000"}}
	routing := &Routing{Outbounds: []Outbound{socks}, Rules: []router.Rule{
		{DomainSuffix: []string{"openai.com", "chatgpt.com"}, Outbound: "lightwarp"},
		{IP: []string{"10.0.0.0/8"}, Outbound: OutboundBlock},
	}, Default: OutboundDirect}
	cases := []struct{ dest, out, why string }{
		{"https://chatgpt.com/c/123", "lightwarp", "rule 1"},
		{"api.openai.com:443", "lightwarp", "rule 1"},
		{"10.1.2.3", OutboundBlock, "rule 2"},
		{"example.org", OutboundDirect, "default"},
	}
	for _, c := range cases {
		var got RouteResult
		if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: c.dest, Routing: routing}, &got); err != nil || got.Outbound != c.out || got.Why != c.why {
			t.Errorf("%s: %+v %v, want %s by %s", c.dest, got, err, c.out, c.why)
		}
	}
	if _, err := ts.call("PUT", "/api/routing", routing, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: "chatgpt.com"}, &res); err != nil || res.Outbound != "lightwarp" || res.Rule != 1 {
		t.Errorf("the server's routing: %+v %v", res, err)
	}
	if code, _ := ts.call("POST", "/api/routing/test", RouteTest{}, nil); code != 400 {
		t.Errorf("no destination: %d", code)
	}
	if code, _ := ts.call("POST", "/api/routing/test", RouteTest{Destination: "x.com", Network: "icmp"}, nil); code != 400 {
		t.Errorf("a bad network: %d", code)
	}
}
