// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/iprodev/novracore/internal/testpeer"
)

// The address the internet sees, asked through the tunnel: of the first
// page that answers, with IPv6 from a page of its own.
func TestAddress(t *testing.T) {
	pages := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "first.test":
			http.Error(w, "too many", http.StatusTooManyRequests)
		case "second.test":
			fmt.Fprint(w, `{"status":"success","query":"203.0.113.10","country":"Sweden","countryCode":"SE","regionName":"Stockholm","city":"Stockholm","lat":59.3293,"lon":18.0686,"as":"AS64500 Example Net AB","org":"Example Net"}`)
		case "six.test":
			fmt.Fprint(w, "2001:db8::10\n")
		}
	}))
	defer pages.Close()
	defer func(p []struct {
		name, url string
		read      func([]byte, *Address) error
	}, six string) {
		addressPages, addressV6 = p, six
	}(addressPages, addressV6)
	addressPages = []struct {
		name, url string
		read      func([]byte, *Address) error
	}{
		{"first", "http://first.test/", readIPInfo},
		{"second", "http://second.test/", readIPAPI},
	}
	addressV6 = "http://six.test/"
	w := testpeer.NewExits()
	for _, h := range []string{"first.test:80", "second.test:80", "six.test:80"} {
		w.Forward(h, pages.Listener.Addr().String())
	}
	e := running(t, w, nil)
	if _, err := e.Address(context.Background()); err == nil {
		t.Error("an address asked for while not connected")
	}
	if err := e.Connect(context.Background(), profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	a, err := e.Address(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := Address{IPv4: "203.0.113.10", IPv6: "2001:db8::10", ASN: 64500, Org: "Example Net AB", Country: "Sweden", CountryCode: "SE", Region: "Stockholm", City: "Stockholm", Lat: 59.3293, Lon: 18.0686, Source: "second"}
	if a != want {
		t.Errorf("the address:\n%+v\nwant\n%+v", a, want)
	}
}

func TestReadAddressPages(t *testing.T) {
	var a Address
	if err := readIPInfo([]byte(`{"ip":"1.2.3.4","city":"Frankfurt am Main","region":"Hesse","country":"DE","loc":"50.1155,8.6842","org":"AS24940 Hetzner Online GmbH"}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.IPv4 != "1.2.3.4" || a.ASN != 24940 || a.Org != "Hetzner Online GmbH" || a.CountryCode != "DE" || a.Lat != 50.1155 || a.City != "Frankfurt am Main" {
		t.Errorf("ipinfo: %+v", a)
	}
	a = Address{}
	if err := readIfconfig([]byte(`{"ip":"5.6.7.8","country":"Netherlands","country_iso":"NL","region_name":"North Holland","city":"Amsterdam","asn":"AS60781","asn_org":"LeaseWeb","latitude":52.37,"longitude":4.89}`), &a); err != nil {
		t.Fatal(err)
	}
	if a.IPv4 != "5.6.7.8" || a.ASN != 60781 || a.Org != "LeaseWeb" || a.Country != "Netherlands" {
		t.Errorf("ifconfig: %+v", a)
	}
	if err := readIPAPI([]byte(`{"status":"fail","message":"quota"}`), &a); err == nil {
		t.Error("a page that failed was taken")
	}
}
