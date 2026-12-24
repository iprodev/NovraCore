// SPDX-License-Identifier: AGPL-3.0-or-later

package redact

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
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

	// A name that is there to be seen stays, through a handler in another too;
	// one that is not does not beside it.
	buf.Reset()
	log = slog.New(NewHandler(struct{ slog.Handler }{NewHandler(slog.NewTextHandler(&buf, nil))}))
	log.Info("a decoy went to s1.example.org", "name", Shown("a.example.test"), "of", "s2.example.org")
	if out := buf.String(); !strings.Contains(out, "name=a.example.test") || strings.Contains(out, "example.org") {
		t.Errorf("a name to be seen: %s", out)
	}
}
