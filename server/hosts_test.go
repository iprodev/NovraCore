// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/iprodev/novracore/internal/config"
)

// A way's hosts: each gives its own chains in links, after the way's own;
// one turned off gives none; what a host may not be is refused.
func TestAWaysHosts(t *testing.T) {
	ts := startServer(t, nil)
	var w WayView
	if code, err := ts.call("POST", "/api/inbounds", WaySpec{Type: "cdn", Host: "cdn.novra.test"}, &w); err != nil || code != http.StatusCreated {
		t.Fatalf("%d %v", code, err)
	}
	hosts := []WayHost{
		{Name: "second.novra.test", Clean: []string{"104.16.1.2"}, Note: "another domain"},
		{Address: "edge.example.net:8443", Name: "third.novra.test"},
		{Name: "off.novra.test", Off: true},
	}
	if _, err := ts.call("PATCH", fmt.Sprintf("/api/inbounds/%d", w.N), ChangeWayRequest{Hosts: &hosts}, &w); err != nil || len(w.Hosts) != 3 {
		t.Fatalf("hosts: %+v %v", w.Hosts, err)
	}
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var cdn []map[string]any
	for _, c := range p.Chains {
		if c.Session != nil && c.Session.Type == "cdn" {
			o := map[string]any{}
			jsonInto(t, c.Session.Options, &o)
			cdn = append(cdn, o)
		}
	}
	forms := len(cdn) / 3
	if forms == 0 || len(cdn) != 3*forms {
		t.Fatalf("%d CDN chains: the way's and two hosts', each in the same forms", len(cdn))
	}
	first, second, third := cdn[0], cdn[forms], cdn[2*forms]
	if first["host"] != "cdn.novra.test" || first["server"] != "cdn.novra.test:443" {
		t.Errorf("the way's own: %v", first)
	}
	if second["host"] != "second.novra.test" || second["server"] != "second.novra.test:443" || fmt.Sprint(second["servers"]) != "[104.16.1.2]" {
		t.Errorf("the second domain's: %v", second)
	}
	if third["host"] != "third.novra.test" || third["server"] != "edge.example.net:8443" || third["servers"] != nil {
		t.Errorf("the third's: %v", third)
	}
	for _, bad := range [][]WayHost{
		{{}},
		{{Name: "1.2.3.4"}},
		{{Address: "a b"}},
		{{Address: "x.test:0"}},
		{{Name: "x.test", Clean: []string{"cdn.example.org"}}},
	} {
		if code, _ := ts.call("PATCH", fmt.Sprintf("/api/inbounds/%d", w.N), ChangeWayRequest{Hosts: &bad}, nil); code != http.StatusBadRequest {
			t.Errorf("hosts %+v: %d", bad, code)
		}
	}
}

func jsonInto(t *testing.T, raw []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatal(err)
	}
}
