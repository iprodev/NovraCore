// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func TestString(t *testing.T) {
	hidden := []string{
		"162.159.192.9", "1.1.1.1", "2606:4700:4700::1111", "fd6e:6f76:7261::1", "192.168.1.1",
		"consumer-masque.cloudflareclient.com", "t.example.com", "digikala.com", "xn--mgba3a4f16a.ir", "s1.example.org",
	}
	for _, s := range hidden {
		for _, in := range []string{s, "to " + s + ":443", "dial tcp " + s + ": i/o timeout", "[" + s + "]:53", "https://" + s + "/dns-query"} {
			out := String(in)
			if strings.Contains(out, s) {
				t.Errorf("%q stays in %q", s, out)
			}
		}
	}
	kept := []string{
		"novra v0.39.0", "warp-masque > direct", "relay > tls:whole > direct", "12:30:45", "geosite:category-ads-all",
		"/data/novra/memory.json", "geo/geosite.dat", "took 1.5s", "port 443", "tls.crt", "rate 1.25", "chain 1.2.3", "engine.connect", "routing.check", "127.0.0.1:1080", "[::1]:53", "0.0.0.0:53",
	}
	for _, s := range kept {
		if out := String(s); out != s {
			t.Errorf("%q became %q", s, out)
		}
	}
	// One address, one tag, all through a run; a port stays.
	a, b := String("to 162.159.192.9:2408"), String("again 162.159.192.9:500")
	re := regexp.MustCompile(`ip-[0-9a-f]{4}`)
	if re.FindString(a) == "" || re.FindString(a) != re.FindString(b) || !strings.HasSuffix(a, ":2408") {
		t.Errorf("tags: %q %q", a, b)
	}
	if String("1.1.1.1") == String("8.8.8.8") {
		t.Error("two addresses, one tag")
	}
}

// An address that ends in two colons is hidden with them, whatever comes after it: a port, what
// went wrong, how long a network's is, the end of a sentence. It has one tag in all of those. None
// at all, which is two colons, stays.
func TestAnAddressThatEndsInColons(t *testing.T) {
	const tag = "ip-[0-9a-f]{4}"
	tags := map[string]bool{}
	for in, want := range map[string]string{
		"[2001:db8:1::]:443":              `\[` + tag + `\]:443`,
		"dial 2001:db8:1::: i/o timeout":  "dial " + tag + ": i/o timeout",
		"2001:db8:1::/48":                 tag + "/48",
		"2001:db8:1::":                    tag,
		"no way to 2001:db8:1::.":         "no way to " + tag + `\.`,
		"https://[2001:db8:1::]/":         `https://\[` + tag + `\]/`,
		"2001:db8:1::, and 2001:db8:1:::": tag + ", and " + tag + ":",
	} {
		out := String(in)
		if !regexp.MustCompile("^" + want + "$").MatchString(out) {
			t.Errorf("%q became %q", in, out)
		}
		for _, one := range regexp.MustCompile(tag).FindAllString(out, -1) {
			tags[one] = true
		}
		if again := String(out); again != out {
			t.Errorf("%q through another handler is %q", out, again)
		}
	}
	if len(tags) != 1 {
		t.Errorf("one address, the tags %v", tags)
	}
	for _, s := range []string{"::", "[::]:443", "listen tcp [::]:443: bind: address already in use", "on :::"} {
		if out := String(s); out != s {
			t.Errorf("%q became %q", s, out)
		}
	}
}

// An address right after a word and a colon is hidden whole, as it is in the address of a relay.
func TestAnAddressAfterAWord(t *testing.T) {
	const tag = "ip-[0-9a-f]{4}"
	for in, want := range map[string]string{
		"stun:8.8.8.8:5349 answered 701 STUN binding request timed out.": "stun:" + tag + ":5349 answered 701 STUN binding request timed out.",
		"turn:203.0.113.7:5349?transport=udp answered 701":               "turn:" + tag + `:5349\?transport=udp answered 701`,
		"turns:203.0.113.7:443?transport=tcp":                            "turns:" + tag + `:443\?transport=tcp`,
		"turn:203.0.113.7":                                               "turn:" + tag,
		"stun:[2001:db8::7]:3478":                                        `stun:\[` + tag + `\]:3478`,
		"turn:[2001:db8::7]?transport=udp":                               `turn:\[` + tag + `\]\?transport=udp`,
		"turns:2001:db8::7":                                              "turns:" + tag,
		"turns:2001:db8:0:0:0:0:0:7 is silent":                           "turns:" + tag + " is silent",
		"TURN:8.8.8.8, and turn:8.8.8.8:1.":                              "TURN:" + tag + ", and turn:" + tag + ":1\\.",
		"turn:user@203.0.113.7:3478":                                     "turn:user@" + tag + ":3478",
		"the peer_ip:203.0.113.7":                                        "the peer_ip:" + tag,
		"route add:203.0.113.7:53":                                       "route add:" + tag + ":53", // a word of letters that an address may have
	} {
		out := String(in)
		if !regexp.MustCompile("^" + want + "$").MatchString(out) {
			t.Errorf("%q became %q", in, out)
		}
		if again := String(out); again != out {
			t.Errorf("%q through another handler is %q", out, again)
		}
	}
	for _, s := range []string{"stun:127.0.0.1:3478", "turn:[::1]:3478", "at:12:30:45", "took:1.5s", "sha-256 ab:cd:ef:01:23:45:67:89:ab", "geosite:category-ads-all", "chain:1.2.3"} {
		if out := String(s); out != s {
			t.Errorf("%q became %q", s, out)
		}
	}
}

// Of the address of a page, all that comes after its host is hidden, wherever it stands: a
// subscription's token is there. What is said beside it stays, and one page has one tag.
func TestWhatComesAfterAHostIsHidden(t *testing.T) {
	const token = "feb6vhkagg7f"
	for _, in := range []string{
		`Get "https://panel.example.com/feb6vhkagg7f/AbCd-0123_xyz": tls: failed to verify certificate`,
		`Get "https://203.0.113.7:2053/s/feb6vhkagg7f?format=novra": EOF`,
		"https://[2001:db8::7]:8443/feb6vhkagg7f#top",
		"https://panel.example.com?token=feb6vhkagg7f",
		"https://panel.example.com#feb6vhkagg7f",
		"https://feb6vhkagg7f:secret@panel.example.com/",
		"http://127.0.0.1:9090/feb6vhkagg7f",
		"panel.example.com/feb6vhkagg7f: no such page",
		"panel.example.com:2053/sub/feb6vhkagg7f.",
		"see (https://panel.example.com/feb6vhkagg7f), or HTTPS://PANEL.EXAMPLE.COM/feb6vhkagg7f",
		"parse \"novra://feb6vhkagg7f\": invalid",
		"vless://feb6vhkagg7f@panel.example.com:443?security=tls",
		"https://panel.example.com/a/b https://other.example.com/feb6vhkagg7f/c",
	} {
		out := String(in)
		if strings.Contains(out, token) || strings.Contains(strings.ToLower(out), "example.com") || strings.Contains(out, "AbCd") || strings.Contains(out, "secret") {
			t.Errorf("%q stays in %q", in, out)
		}
		if again := String(out); again != out {
			t.Errorf("%q through another handler is %q", out, again)
		}
	}
	out := String(`Get "https://panel.example.com/feb6vhkagg7f/x": tls: failed to verify certificate: x509: no IP SANs`)
	if !regexp.MustCompile(`^Get "https://host-[0-9a-f]{4}/path-[0-9a-f]{4}": tls: failed to verify certificate: x509: no IP SANs$`).MatchString(out) {
		t.Errorf("what is said beside it: %s", out)
	}
	if a, b := String("https://a.example.com/x"), String("got https://a.example.com/x."); !strings.Contains(b, a) || String("https://a.example.com/y") == a {
		t.Errorf("one page, one tag: %q, %q", a, b)
	}
	for in, want := range map[string]string{
		"http://127.0.0.1:1080": "http://127.0.0.1:1080", "http://127.0.0.1:1080/": "http://127.0.0.1:1080/", "socks5://127.0.0.1:1080": "socks5://127.0.0.1:1080",
	} {
		if out := String(in); out != want {
			t.Errorf("%q became %q", in, out)
		}
	}
}

func TestHandler(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(NewHandler(slog.NewTextHandler(&buf, nil)))
	err := &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("162.159.198.1"), Port: 443}, Err: errors.New("i/o timeout")}
	log.With("resolver", "8.8.8.8:53").WithGroup("g").Info("connected to s1.example.org", "err", err, "addrs", []string{"1.1.1.1"}, "n", 3,
		slog.Group("in", "endpoint", "[2606:4700::6810:84e5]:443"))
	out := buf.String()
	for _, s := range []string{"8.8.8.8", "s1.example.org", "162.159.198.1", "1.1.1.1", "2606:4700::6810:84e5"} {
		if strings.Contains(out, s) {
			t.Errorf("%q in %s", s, out)
		}
	}
	if !strings.Contains(out, "n=3") || !strings.Contains(out, ":443") {
		t.Errorf("too much went: %s", out)
	}

	// The text of an error of a page that could not be fetched has all of its address.
	buf.Reset()
	log.Debug("a page could not be fetched", "err", &url.Error{Op: "Get", URL: "https://s1.example.org/feb6vhkagg7f/token", Err: err})
	log.Info("a page could not be fetched", "err", fmt.Errorf("the page: %w", &url.Error{Op: "Get", URL: "https://s1.example.org/feb6vhkagg7f/token", Err: err}))
	if out := buf.String(); strings.Contains(out, "feb6") || strings.Contains(out, "token") || !strings.Contains(out, "i/o timeout") {
		t.Errorf("a page's address: %s", out)
	}

	// A name that is there to be seen stays, through a handler in another too;
	// one that is not does not beside it.
	buf.Reset()
	log = slog.New(NewHandler(struct{ slog.Handler }{NewHandler(slog.NewTextHandler(&buf, nil))}))
	log.Info("a decoy went to s1.example.org", "name", Shown("a.example.test"), "of", "s2.example.org")
	if out := buf.String(); !strings.Contains(out, "name=a.example.test") || strings.Contains(out, "example.org") {
		t.Errorf("a name to be seen: %s", out)
	}
}
