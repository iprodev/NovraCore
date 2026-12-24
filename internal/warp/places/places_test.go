// SPDX-License-Identifier: AGPL-3.0-or-later

package places

import (
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// What comes with Novra leaves nothing out, and what the user sets takes the
// place of the list it is for, whole, and of no other.
func TestOn(t *testing.T) {
	names := []string{"names", "http3.addresses", "http3.ports", "http2.addresses", "http2.ports", "wireguard.addresses", "wireguard.ports", "api", "resolvers", "fill"}
	first := On(Lists{})
	if !reflect.DeepEqual(first.Lists, Initial()) || len(first.From) != len(names) {
		t.Fatalf("with nothing set: %+v", first)
	}
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	json.Unmarshal(raw, &all)
	for _, n := range names {
		if first.From[n] != Builtin {
			t.Errorf("%s is from %q", n, first.From[n])
		}
		kind, list, of := strings.Cut(n, ".")
		v := all[kind]
		if m, ok := v.(map[string]any); of && ok {
			v = m[list]
		}
		if list, isList := v.([]any); v == nil || v == "" || isList && len(list) == 0 {
			t.Errorf("%s: nothing comes with Novra", n)
		}
	}

	mine := Lists{Names: []string{"mine.example.test"}, HTTP2: Places{Addresses: []string{"203.0.113.0/24"}}, WireGuard: Places{Ports: []int{878}}, Fill: "http://192.0.2.1"}
	now := On(mine)
	if !reflect.DeepEqual(now.Names, mine.Names) || !reflect.DeepEqual(now.HTTP2, Places{mine.HTTP2.Addresses, first.HTTP2.Ports}) ||
		!reflect.DeepEqual(now.WireGuard, Places{first.WireGuard.Addresses, mine.WireGuard.Ports}) || now.Fill != mine.Fill || !reflect.DeepEqual(now.HTTP3, first.HTTP3) {
		t.Errorf("with some set: %+v", now.Lists)
	}
	for n, from := range now.From {
		want := Builtin
		if n == "names" || n == "http2.addresses" || n == "wireguard.ports" || n == "fill" {
			want = User
		}
		if from != want {
			t.Errorf("%s is from %q, want %q", n, from, want)
		}
	}
	if !reflect.DeepEqual(On(Lists{}).Lists, first.Lists) {
		t.Error("what comes with Novra was changed")
	}
}

func TestValidate(t *testing.T) {
	for raw, want := range map[string]string{
		`{}`: "",
		`{"names":["a.example.test"],"http3":{"addresses":["203.0.113.7","203.0.113.7:878","2001:db8::1","[2001:db8::1]:443","203.0.113.0/24","2001:db8::/48"],"ports":[1,65535]},
			"api":["a.example.test","a.example.test@203.0.113.7","a.example.test@2001:db8::1"],"resolvers":["203.0.113.7","2001:db8::1"],"fill":"https://a.example.test/x"}`: "",
		`{"names":["a"]}`: "names",
		`{"http3":{"addresses":["a.example.test"]}}`:     "http3: addresses",
		`{"http2":{"addresses":["203.0.113.7:0"]}}`:      "http2: addresses",
		`{"wireguard":{"addresses":["203.0.113.0/33"]}}`: "wireguard: addresses",
		`{"wireguard":{"ports":[0]}}`:                    "wireguard: ports",
		`{"wireguard":{"ports":[65536]}}`:                "wireguard: ports",
		`{"api":["https://a.example.test"]}`:             "api",
		`{"api":["a.example.test@b.example.test"]}`:      "api",
		`{"resolvers":["a.example.test"]}`:               "resolvers",
		`{"fill":"a.example.test"}`:                      "fill",
		`{"fill":"https://a.example.test/?bytes=1"}`:     "fill",
		`{"fill":"ftp://a.example.test"}`:                "fill",
	} {
		var l Lists
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatal(err)
		}
		if err := l.Validate(); (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", raw, err)
		}
	}
	many := Lists{HTTP3: Places{Addresses: make([]string, MostAddresses+1)}}
	if many.Validate() == nil {
		t.Error("more addresses than there may be")
	}
	if r, err := ParseRoute("a.example.test@203.0.113.7"); err != nil || r != (Route{"a.example.test", netip.MustParseAddr("203.0.113.7")}) {
		t.Errorf("a name at an address: %v, %v", r, err)
	}
}

// The endpoints to try: of each address and range in turn, on each port in turn,
// none twice, and of IPv6 only where the device has it.
func TestEndpoints(t *testing.T) {
	all := Initial()
	v6 := func(list []netip.AddrPort) (n int) {
		for _, e := range list {
			if e.Addr().Is6() {
				n++
			}
		}
		return n
	}
	for _, k := range []Kind{HTTP3, HTTP2, WireGuard} {
		p := all.Of(k)
		for _, six := range []bool{false, true} {
			got := p.Endpoints(54, six)
			seen := map[netip.AddrPort]bool{}
			for _, e := range got {
				if seen[e] || !p.Has(e) {
					t.Errorf("%s: %s: twice, or none of them", k, e)
				}
				seen[e] = true
			}
			if (v6(got) > 0) != six {
				t.Errorf("%s: %d of IPv6, the device having it: %v", k, v6(got), six)
			}
			if !six && k == HTTP3 && len(got) != 4*7 {
				t.Errorf("%s: %d endpoints, want the four addresses on the seven ports", k, len(got))
			}
			if k != HTTP3 && len(got) != 54 {
				t.Errorf("%s: %d endpoints", k, len(got))
			}
		}
	}

	// Over HTTP/2 two of three are of the range that answers the most.
	n, near := 0, netip.MustParsePrefix("162.159.199.0/24")
	for _, e := range all.HTTP2.Endpoints(30, false) {
		if near.Contains(e.Addr()) {
			n++
		}
	}
	if n != 20 {
		t.Errorf("%d of 30 in %s", n, near)
	}
	// Over WireGuard as many ports as there are, and every range.
	ports, ranges := map[uint16]bool{}, map[netip.Prefix]int{}
	for _, e := range all.WireGuard.Endpoints(54, false) {
		ports[e.Port()] = true
		r, _ := e.Addr().Prefix(24)
		ranges[r]++
	}
	if len(ports) != 54 || len(ranges) != 7 {
		t.Errorf("%d ports in %d ranges", len(ports), len(ranges))
	}

	// All there is of a few; an address with its own port, on that alone.
	few := Places{Addresses: []string{"203.0.113.0/30", "192.0.2.1:878", "nonsense"}, Ports: []int{1, 2}}
	got := few.Endpoints(100, true)
	if len(got) != 5 || !few.Has(netip.MustParseAddrPort("192.0.2.1:878")) || few.Has(netip.MustParseAddrPort("192.0.2.1:1")) || few.Has(netip.MustParseAddrPort("198.51.100.1:1")) {
		t.Errorf("of a few: %v", got)
	}
	if got := (Places{Addresses: []string{"203.0.113.7"}}).Endpoints(5, true); len(got) != 0 {
		t.Errorf("with no port: %v", got)
	}
}
