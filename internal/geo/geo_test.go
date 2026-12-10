// SPDX-License-Identifier: AGPL-3.0-or-later

package geo

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestTheListsThatComeWithNovra(t *testing.T) {
	site, from, err := Files{}.Read(KindSite)
	if err != nil || from != "built in" {
		t.Fatalf("site: %v %s", err, from)
	}
	tags, err := SiteTags(site)
	if err != nil || len(tags) < 1000 {
		t.Fatalf("%d site tags, %v", len(tags), err)
	}
	sites, err := Sites(site, []string{"CN", "category-ir", "category-ads-all", "no-such-tag"})
	if err != nil {
		t.Fatal(err)
	}
	if len(sites["cn"]) < 1000 || len(sites["category-ir"]) < 50 || len(sites["category-ads-all"]) < 100 {
		t.Errorf("cn %d, category-ir %d, ads %d", len(sites["cn"]), len(sites["category-ir"]), len(sites["category-ads-all"]))
	}
	if _, ok := sites["no-such-tag"]; ok {
		t.Error("a tag that is not there came back")
	}
	ads := false
	for _, d := range sites["category-ads-all"] {
		if d.Has("ads") {
			ads = true
		}
	}
	if !ads {
		t.Error("no entry of category-ads-all has the attribute ads")
	}

	ip, _, err := Files{}.Read(KindIP)
	if err != nil {
		t.Fatal(err)
	}
	ips, err := IPs(ip, []string{"cn", "ir", "ru", "us"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cc := range []string{"cn", "ir", "ru", "us"} {
		if len(ips[cc].Prefixes) < 100 {
			t.Errorf("geoip:%s has %d prefixes", cc, len(ips[cc].Prefixes))
		}
	}
	// 2.144.0.0/14 is Iran's, 1.0.1.0/24 China's.
	has := func(l IPList, a string) bool {
		addr := netip.MustParseAddr(a)
		return slices.ContainsFunc(l.Prefixes, func(p netip.Prefix) bool { return p.Contains(addr) })
	}
	if !has(ips["ir"], "2.144.0.1") || !has(ips["cn"], "1.0.1.1") || has(ips["cn"], "2.144.0.1") {
		t.Error("the countries' addresses are not where they should be")
	}
	if Sources() == "" {
		t.Error("where the lists came from is not said")
	}
}

func TestFilesOfOnesOwn(t *testing.T) {
	dir := t.TempDir()
	mine := WriteSites([]string{"mine"}, map[string][]Domain{"mine": {
		{Type: Full, Value: "a.example"}, {Type: Suffix, Value: "b.example", Attrs: []string{"x"}},
		{Type: Plain, Value: "word"}, {Type: Regex, Value: `^c\d+\.example$`},
	}})
	if err := os.WriteFile(filepath.Join(dir, "geosite.dat"), mine, 0o600); err != nil {
		t.Fatal(err)
	}
	f := Files{Dir: dir}
	b, from, err := f.Read(KindSite)
	if err != nil || from != filepath.Join(dir, "geosite.dat") {
		t.Fatalf("%v %s", err, from)
	}
	sites, _ := Sites(b, []string{"mine"})
	if len(sites["mine"]) != 4 || sites["mine"][1].Value != "b.example" || !sites["mine"][1].Has("x") || sites["mine"][3].Type != Regex {
		t.Errorf("read back: %+v", sites["mine"])
	}
	if _, from, _ := f.Read(KindIP); from != "built in" {
		t.Errorf("a kind not in the directory came from %s", from)
	}
	if err := f.Forget(KindSite); err != nil {
		t.Fatal(err)
	}
	if _, from, _ := f.Read(KindSite); from != "built in" {
		t.Errorf("after Forget: %s", from)
	}

	ip := WriteIPs([]string{"xx"}, map[string][]netip.Prefix{"xx": {netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}})
	ips, err := IPs(ip, []string{"XX"})
	if err != nil || len(ips["xx"].Prefixes) != 2 || ips["xx"].Prefixes[1].String() != "2001:db8::/32" {
		t.Errorf("geoip read back: %+v %v", ips, err)
	}
	if _, err := Sites([]byte{0x0a, 0x05, 0x01}, []string{"x"}); err == nil {
		t.Error("a file cut short was read")
	}
}

func TestUpdate(t *testing.T) {
	site := WriteSites([]string{"one"}, map[string][]Domain{"one": {{Type: Full, Value: "one.example"}}})
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write(site)
	z.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/geosite.dat":
			w.Write(site)
		case "/geosite.dat.gz":
			w.Write(gz.Bytes())
		case "/junk":
			w.Write([]byte("<html>not a list</html>"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	f := Files{Dir: filepath.Join(t.TempDir(), "geo")}
	for _, path := range []string{"/geosite.dat", "/geosite.dat.gz"} {
		info, err := f.Update(context.Background(), srv.Client(), KindSite, srv.URL+path)
		if err != nil || info.Tags != 1 || info.Size != len(site) {
			t.Fatalf("%s: %+v %v", path, info, err)
		}
		b, _, _ := f.Read(KindSite)
		if !bytes.Equal(b, site) {
			t.Errorf("%s: not what was downloaded", path)
		}
	}
	for _, path := range []string{"/junk", "/missing"} {
		if _, err := f.Update(context.Background(), srv.Client(), KindSite, srv.URL+path); err == nil {
			t.Errorf("%s was taken", path)
		}
	}
	if b, _, _ := f.Read(KindSite); !bytes.Equal(b, site) {
		t.Error("a failed update changed the file")
	}
}
