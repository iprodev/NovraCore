// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
)

// Lists downloaded from addresses, as Iran's are by Chocolate4U: the
// routing reads them as soon as they are in, and a list that does not
// read is not taken.
func TestListsFromAddresses(t *testing.T) {
	site := geo.WriteSites([]string{"ir", "ads"}, map[string][]geo.Domain{
		"ir":  {{Type: geo.Suffix, Value: "ir"}, {Type: geo.Full, Value: "digikala.com"}},
		"ads": {{Type: geo.Suffix, Value: "ads.example"}},
	})
	ip := geo.WriteIPs([]string{"ir"}, map[string][]netip.Prefix{"ir": {netip.MustParsePrefix("2.144.0.0/14")}})
	security := geo.WriteSites([]string{"malware"}, map[string][]geo.Domain{"malware": {{Type: geo.Suffix, Value: "bad.example"}}})
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if broken.Load() {
			w.Write([]byte("<html>no</html>"))
			return
		}
		switch r.URL.Path {
		case "/geosite.dat":
			w.Write(site)
		case "/geoip.dat":
			w.Write(ip)
		case "/security.dat":
			w.Write(security)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ts := startServer(t, nil)
	lists := GeoLists{SiteURL: srv.URL + "/geosite.dat", IPURL: srv.URL + "/geoip.dat",
		Files: []GeoFile{{Name: "security.dat", URL: srv.URL + "/security.dat"}}, EveryH: 12}
	var v GeoView
	if _, err := ts.call("PUT", "/api/geo", lists, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Files) != 3 || v.Updated.IsZero() || v.Next.Sub(v.Updated).Hours() != 12 {
		t.Fatalf("%+v", v)
	}
	for _, f := range v.Files {
		if f.Error != "" || f.Origin == geo.BuiltIn || f.Tags == 0 {
			t.Errorf("%+v", f)
		}
	}
	if v.Files[2].Kind != string(geo.KindSite) || v.Files[1].Kind != string(geo.KindIP) {
		t.Errorf("kinds: %+v", v.Files)
	}

	// The routing names them, and the tester sees them.
	routing := Routing{Rules: []router.Rule{
		{Domain: []string{"ext:security.dat:malware", "geosite:ads"}, Outbound: OutboundBlock},
		{Domain: []string{"geosite:ir"}, IP: []string{"geoip:ir"}, Outbound: OutboundDirect},
	}, Outbounds: []Outbound{{Tag: "out", Type: OutboundSOCKS5, Servers: []string{"127.0.0.1:40000"}}}, Default: "out"}
	if _, err := ts.call("PUT", "/api/routing", routing, nil); err != nil {
		t.Fatal(err)
	}
	for dest, want := range map[string]string{"x.bad.example": OutboundBlock, "digikala.com": OutboundDirect, "2.145.1.1": OutboundDirect, "example.org": "out"} {
		var res RouteResult
		if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: dest}, &res); err != nil || res.Outbound != want {
			t.Errorf("%s: %+v %v", dest, res, err)
		}
	}

	// A download that does not read leaves what was there.
	broken.Store(true)
	if _, err := ts.call("POST", "/api/geo/update", nil, &v); err != nil {
		t.Fatal(err)
	}
	for _, f := range v.Files {
		if f.Error == "" || f.Tags == 0 {
			t.Errorf("a failed download: %+v", f)
		}
	}
	var res RouteResult
	if ts.call("POST", "/api/routing/test", RouteTest{Destination: "x.bad.example"}, &res); res.Outbound != OutboundBlock {
		t.Errorf("after a failed download: %+v", res)
	}

	// Bad lists are refused; none brings back those that come with Novra.
	for _, bad := range []GeoLists{
		{SiteURL: "ftp://x/geosite.dat"},
		{Files: []GeoFile{{Name: "geosite.dat", URL: srv.URL}}},
		{Files: []GeoFile{{Name: "../x.dat", URL: srv.URL}}},
		{Files: []GeoFile{{Name: "a.dat"}}},
		{EveryH: -2},
	} {
		if code, _ := ts.call("PUT", "/api/geo", bad, nil); code != 400 {
			t.Errorf("%+v: %d", bad, code)
		}
	}
	if code, _ := ts.call("PUT", "/api/geo", GeoLists{}, nil); code != 400 {
		t.Errorf("a list the routing names was taken away: %d", code)
	}
	if _, err := ts.call("PUT", "/api/routing", Routing{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ts.call("PUT", "/api/geo", GeoLists{}, &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Files) != 2 || v.Files[0].Origin != geo.BuiltIn || v.Files[1].Origin != geo.BuiltIn || ts.File().Geo != nil {
		t.Errorf("back to those that come with Novra: %+v", v)
	}
}
