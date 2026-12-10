// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/transport"
)

func TestListNames(t *testing.T) {
	l, err := ParseList(strings.NewReader(`
# a comment
example.com
.Example.ORG.   # as it is sometimes written
*.example.net
ir
xn--mgba3a4f16a
`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"example.com":             true,
		"www.example.com":         true,
		"a.b.example.com":         true,
		"notexample.com":          false,
		"example.com.evil.test":   false,
		"com":                     false,
		"example.org":             true,
		"www.example.net":         true,
		"example.net":             true,
		"ir":                      true,
		"bank.ir":                 true,
		"air":                     false,
		"bank.irk":                false,
		"sub.xn--mgba3a4f16a":     true,
		"xn--mgba3a4f16a.example": false,
	} {
		if got := l.HasName(name); got != want {
			t.Errorf("HasName(%q) = %v, want %v", name, got, want)
		}
	}
	if names, spans := l.Size(); names != 5 || spans != 0 {
		t.Errorf("size %d names, %d spans", names, spans)
	}
}

func TestListAddresses(t *testing.T) {
	l, err := ParseList(strings.NewReader(`
10.0.0.0/8
192.0.2.7
192.0.2.8/31
192.0.2.10/31
198.51.100.130/25   # an address inside its prefix
0.0.0.0/32
255.255.255.255
2001:db8::/32
::ffff:203.0.113.0/120
ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
`))
	if err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]bool{
		"10.0.0.0":             true,
		"10.255.255.255":       true,
		"9.255.255.255":        false,
		"11.0.0.0":             false,
		"192.0.2.6":            false,
		"192.0.2.7":            true,
		"192.0.2.9":            true,
		"192.0.2.11":           true,
		"192.0.2.12":           false,
		"198.51.100.128":       true,
		"198.51.100.255":       true,
		"198.51.100.127":       false,
		"0.0.0.0":              true,
		"0.0.0.1":              false,
		"255.255.255.255":      true,
		"255.255.255.254":      false,
		"2001:db8::1":          true,
		"2001:db8:ffff:ffff::": true,
		"2001:db9::":           false,
		"2001:db7:ffff::":      false,
		"203.0.113.9":          true,
		"::ffff:203.0.113.9":   true,
		"::ffff:10.1.2.3":      true,
		"203.0.114.0":          false,
		"::":                   false,
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff": true,
		"ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe": false,
	} {
		if got := l.HasAddr(netip.MustParseAddr(text)); got != want {
			t.Errorf("HasAddr(%s) = %v, want %v", text, got, want)
		}
	}
	// 192.0.2.7 to .11 touch and are one run.
	if _, spans := l.Size(); spans != 8 {
		t.Errorf("%d runs of addresses, want 8: %v %v", spans, l.v4, l.v6)
	}
}

func TestListRefuses(t *testing.T) {
	for _, entry := range []string{
		"1.2.3", "1.2.3.4.5", "300.1.1.1", "10.0.0.0/33", "example.com:443", "exa mple.com",
		"http://example.com", "-", "a..b", "ایران", "example.com/24", "fe80::1%eth0", "::ffff:1.2.3.4/64",
		strings.Repeat("a", 64) + ".com",
	} {
		if _, err := ParseList(strings.NewReader("example.com\n" + entry + "\n")); err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%q: %v", entry, err)
		}
	}
	if _, err := ParseList(strings.NewReader("ایران")); err == nil || !strings.Contains(err.Error(), "xn--") {
		t.Errorf("a name that is not in its xn-- form: %v", err)
	}
}

func TestLoadList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "work.txt")
	if err := os.WriteFile(path, []byte("intranet.example\n10.20.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := LoadList(path)
	if err != nil {
		t.Fatal(err)
	}
	if !l.HasName("wiki.intranet.example") || !l.HasAddr(netip.MustParseAddr("10.20.30.40")) {
		t.Error("the list does not hold what the file does")
	}
	if _, err := LoadList(filepath.Join(dir, "missing.txt")); err == nil {
		t.Error("a file that is not there was read")
	}
	if err := os.WriteFile(path, []byte("fine.example\nnot a name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadList(path); err == nil || !strings.Contains(err.Error(), "work.txt: line 2") {
		t.Errorf("a list with a bad line: %v", err)
	}
}

// The lists that come with Novra hold what they are for: a country's names
// and addresses, and what is not on the internet at all.
func TestBuiltinLists(t *testing.T) {
	r, err := New(Config{Direct: []string{"iran", "cn", "ru", ListPrivate}})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"ir": "list ir", "example.ir": "list ir", "www.bank.co.ir": "list ir", "xn--mgba3a4f16a": "list ir",
		"digikala.com": "list ir", "baidu.com": "list cn", "www.qq.com": "list cn", "example.cn": "list cn",
		"xn--fiqs8s": "list cn", "yandex.ru": "list ru", "vk.com": "list ru", "xn--p1ai": "list ru",
		"printer.local": "list private", "localhost": "list private",
		"example.com": "default", "ir.example.com": "default", "example.iq": "default", "google.com": "default",
	} {
		if got := r.Route("tcp", addr(t, name+":443")).Why; got != want {
			t.Errorf("%s: %s, not %s", name, got, want)
		}
	}
	for text, want := range map[string]string{
		"2.144.0.1": "list ir", "5.200.200.200": "list ir", "114.114.114.114": "list cn", "223.5.5.5": "list cn",
		"77.88.8.8": "list ru", "127.0.0.1": "list private", "10.1.2.3": "list private", "172.31.255.255": "list private",
		"172.32.0.0": "default", "192.168.1.1": "list private", "169.254.1.1": "list private", "100.64.0.1": "list private",
		"100.128.0.0": "default", "0.1.2.3": "list private", "::1": "list private", "fe80::1": "list private",
		"fd00::1": "list private", "2001:db8::1": "default",
		"1.1.1.1": "default", "8.8.8.8": "default", "9.9.9.9": "default", "162.159.192.1": "default",
		"2606:4700:4700::1111": "default", "2001:4860:4860::8888": "default",
	} {
		addr := netip.MustParseAddr(text)
		if got := r.Route("udp", transport.AddressFromAddrPort(netip.AddrPortFrom(addr, 53))).Why; got != want {
			t.Errorf("%s: %s, not %s", text, got, want)
		}
	}
	for name, want := range map[string]bool{"iran": true, "ir": true, "cn": true, "us": true, "gb": true, ListPrivate: true, "work": false, "zz": false, "": false, "IR": false} {
		if Builtin(name) != want {
			t.Errorf("Builtin(%q) = %v", name, !want)
		}
	}
	if got := topLevelDomains("gb"); !slices.Contains(got, "uk") {
		t.Errorf("Britain's domains: %v", got)
	}
	if n := len(Countries()); n < 240 {
		t.Errorf("lists come for %d countries", n)
	}
}

// The runs of a list do not overlap and are in order, whatever order and
// overlap the entries came in; that is what looking an address up relies
// on.
func TestListMerges(t *testing.T) {
	l, err := ParseList(strings.NewReader("10.0.0.0/8\n10.1.0.0/16\n9.0.0.0/8\n10.0.0.0/8\n11.0.0.0/32\n192.0.2.0/24\n192.0.0.0/16\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.v4) != 2 {
		t.Fatalf("runs: %v", l.v4)
	}
	if l.v4[0].first.String() != "9.0.0.0" || l.v4[0].last.String() != "11.0.0.0" || l.v4[1].first.String() != "192.0.0.0" || l.v4[1].last.String() != "192.0.255.255" {
		t.Errorf("runs: %v", l.v4)
	}
	r, err := New(Config{Direct: []string{"ir", "cn"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, spans := range [][]span{r.rules[0].addrs.v4, r.rules[0].addrs.v6, r.rules[1].addrs.v4, r.rules[1].addrs.v6} {
		for i := range spans {
			if spans[i].last.Less(spans[i].first) {
				t.Errorf("run %d ends before it begins: %v", i, spans[i])
			}
			if i > 0 && !spans[i-1].last.Next().Less(spans[i].first) {
				t.Errorf("runs %d and %d overlap or touch: %v %v", i-1, i, spans[i-1], spans[i])
			}
		}
	}
}

// Whatever a file holds, reading it as a list ends in a list whose runs
// are in order and apart, or in an error.
func FuzzParseList(f *testing.F) {
	f.Add("example.com\n10.0.0.0/8\n# comment\n::1\n")
	f.Add("10.0.0.0/8\n10.0.0.0/9\n9.255.255.255\n11.0.0.0\n")
	f.Add("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff\n::/0\n0.0.0.0/0\n255.255.255.255\n")
	f.Add(".ir\n*.example.org.\n")
	f.Fuzz(func(t *testing.T, text string) {
		l, err := ParseList(strings.NewReader(text))
		if err != nil {
			return
		}
		for _, spans := range [][]span{l.v4, l.v6} {
			for i := range spans {
				if spans[i].last.Less(spans[i].first) {
					t.Fatalf("run %d ends before it begins: %v", i, spans[i])
				}
				if i > 0 && !spans[i-1].last.Next().Less(spans[i].first) {
					t.Fatalf("runs %d and %d overlap or touch: %v %v", i-1, i, spans[i-1], spans[i])
				}
				if !l.HasAddr(spans[i].first) || !l.HasAddr(spans[i].last) {
					t.Fatalf("run %d is not found by its own ends: %v", i, spans[i])
				}
			}
		}
		for name := range l.names {
			if !l.HasName(name) || !l.HasName("www."+name) && len(name) < 200 {
				t.Fatalf("the name %q is not found", name)
			}
		}
	})
}
