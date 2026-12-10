// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
)

// An Xray routing is imported, checked, and the lists it reads are told of
// and downloaded, over the API.
func TestRoutingOverTheAPI(t *testing.T) {
	ctx := context.Background()
	s := start(t)
	c := s.client(t)

	xray := `{"outbounds": [{"tag": "proxy", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}],
	  "routing": {"rules": [
	    {"domain": ["geosite:cn"], "outboundTag": "direct"},
	    {"domain": ["domain:work.example"], "outboundTag": "office"},
	    {"inboundTag": ["api"], "outboundTag": "api"}]}}`
	var imported RoutingImportResult
	// The configuration may come as a string that holds it.
	asText, _ := json.Marshal(xray)
	err := c.Call(ctx, MethodRoutingImport, RoutingImportParams{Xray: asText, Outbounds: map[string]string{"office": "warp"}}, &imported)
	if codeOf(err) != CodeInvalidParams || !strings.Contains(err.Error(), `no profile "warp"`) {
		t.Fatalf("an outbound to a profile that is not there: %v", err)
	}
	link, err := config.EncodeLink(testpeer.ExitsProfile("warp", "a"))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Call(ctx, MethodProfilesImport, ImportParams{Link: link}, nil); err != nil {
		t.Fatal(err)
	}
	before, err := s.store.Settings()
	if err != nil {
		t.Fatal(err)
	}
	before.Routing.Lists = map[string]string{"work": "/srv/work.txt"}
	before.Routing.Direct = []string{"ir"}
	if err := s.store.PutSettings(before); err != nil {
		t.Fatal(err)
	}
	// Without apply, the settings stay as they are.
	if err := c.Call(ctx, MethodRoutingImport, RoutingImportParams{Xray: []byte(xray), Outbounds: map[string]string{"office": "warp"}}, &imported); err != nil {
		t.Fatal(err)
	}
	if len(imported.Routing.Rules) != 2 || imported.Routing.Rules[1].Outbound != "warp" || len(imported.Warnings) != 1 {
		t.Errorf("imported: %+v", imported)
	}
	if now, _ := s.store.Settings(); !slices.Equal(now.Routing.Direct, []string{"ir"}) {
		t.Errorf("settings changed without apply: %+v", now.Routing)
	}
	if err := c.Call(ctx, MethodRoutingImport, RoutingImportParams{Xray: []byte(xray), Outbounds: map[string]string{"office": "warp"}, Apply: true}, &imported); err != nil {
		t.Fatal(err)
	}
	now, _ := s.store.Settings()
	if len(now.Routing.Rules) != 2 || len(now.Routing.Direct) != 0 || now.Routing.Lists["work"] != "/srv/work.txt" {
		t.Errorf("settings after apply: %+v", now.Routing)
	}

	var checked RoutingCheckResult
	if err := c.Call(ctx, MethodRoutingCheck, RoutingCheckParams{Destinations: []string{"www.baidu.com", "git.work.example:22", "192.0.2.1"}}, &checked); err != nil {
		t.Fatal(err)
	}
	want := []RouteDecision{
		{Destination: "www.baidu.com:443", Network: "tcp", Action: "direct", Why: "rule 1"},
		{Destination: "git.work.example:22", Network: "tcp", Action: "tunnel", Outbound: "warp", Why: "rule 2"},
		{Destination: "192.0.2.1:443", Network: "tcp", Action: "tunnel", Why: "default"},
	}
	if !slices.Equal(checked.Decisions, want) {
		t.Errorf("checked: %+v", checked.Decisions)
	}
	// Another routing than the one in the settings.
	other := router.Config{Rules: []router.Rule{{Protocol: []string{"quic"}, Action: router.Block}}}
	if err := c.Call(ctx, MethodRoutingCheck, RoutingCheckParams{Destinations: []string{"example.com"}, UDP: true, Protocol: "quic", Routing: &other}, &checked); err != nil || checked.Decisions[0].Action != "block" || checked.Decisions[0].Network != "udp" {
		t.Errorf("another routing: %+v, %v", checked, err)
	}

	var info GeoInfoResult
	if err := c.Call(ctx, MethodGeoInfo, nil, &info); err != nil {
		t.Fatal(err)
	}
	if len(info.Files) != 2 || info.Files[0].Origin != geo.BuiltIn || info.Files[0].Tags < 1000 || info.Files[1].Tags < 200 ||
		!slices.Contains(info.Countries, "cn") || !strings.Contains(info.Sources, "v2fly") {
		t.Errorf("geo.info: %+v", info.Files)
	}

	// A list of one's own, downloaded, takes the place of Novra's.
	own := geo.WriteSites([]string{"mine"}, map[string][]geo.Domain{"mine": {{Type: geo.Suffix, Value: "mine.test"}}})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(own) }))
	defer server.Close()
	var updated GeoUpdateResult
	// The server sends names, which are not addresses.
	if err := c.Call(ctx, MethodGeoUpdate, GeoUpdateParams{Kind: "geoip", URL: server.URL}, &updated); err == nil || !strings.Contains(err.Error(), "not a geoip.dat") {
		t.Errorf("a geosite file for a geoip file: %v", err)
	}
	if err := c.Call(ctx, MethodGeoUpdate, GeoUpdateParams{Kind: "geosite", URL: server.URL}, &updated); err != nil {
		t.Fatal(err)
	}
	if len(updated.Updated) != 1 || updated.Updated[0].Tags != 1 || updated.Updated[0].Kind != geo.KindSite {
		t.Errorf("geo.update: %+v", updated)
	}
	if err := c.Call(ctx, MethodGeoInfo, nil, &info); err != nil || info.Files[0].Origin == geo.BuiltIn || info.Files[0].Tags != 1 {
		t.Errorf("geo.info after an update: %+v, %v", info.Files, err)
	}
	mine := router.Config{Rules: []router.Rule{{Domain: []string{"geosite:mine"}, Action: router.Direct}}}
	if err := c.Call(ctx, MethodRoutingCheck, RoutingCheckParams{Destinations: []string{"a.mine.test"}, Routing: &mine}, &checked); err != nil || checked.Decisions[0].Why != "rule 1" {
		t.Errorf("a tag of the downloaded list: %+v, %v", checked, err)
	}
	// The settings' routing reads geosite:cn, which the downloaded list
	// does not have.
	if err := c.Call(ctx, MethodRoutingCheck, RoutingCheckParams{Destinations: []string{"a.mine.test"}}, &checked); codeOf(err) != CodeInvalidParams {
		t.Errorf("a tag the downloaded list does not have: %v", err)
	}

	for name, p := range map[string]GeoUpdateParams{
		"no such kind": {Kind: "geofoo"},
		"url, no kind": {URL: server.URL},
		"not http":     {Kind: "geoip", URL: "ftp://example.com/geoip.dat"},
	} {
		if err := c.Call(ctx, MethodGeoUpdate, p, nil); codeOf(err) != CodeInvalidParams {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, p := range map[string]RoutingCheckParams{
		"nothing":     {},
		"bad address": {Destinations: []string{"not a name"}},
	} {
		if err := c.Call(ctx, MethodRoutingCheck, p, nil); codeOf(err) != CodeInvalidParams {
			t.Errorf("%s: %v", name, err)
		}
	}
}
