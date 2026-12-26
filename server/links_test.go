// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"reflect"
	"strings"
	"testing"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/sharelink"
)

// linkFiles are servers with every kind of way in, in every form, as the links of their users
// have them.
func linkFiles() map[string]*File {
	hexes := func(n int) string { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }
	text := func(n int) string { b := make([]byte, n); rand.Read(b); return base64.StdEncoding.EncodeToString(b) }
	ways := func(forms ...string) []Inbound {
		return []Inbound{
			{Type: InboundCDN, Listen: ":2082", Host: "cdn.example.test", Path: "/" + hexes(8), Fingerprint: "chrome", Clean: []string{"203.0.113.20", "203.0.113.21", "203.0.113.22:2053"}, Forms: forms},
			{Type: InboundWebRTC, Listen: ":7882", User: "aBc+", Secret: text(18)},
			{Type: InboundQUIC, Listen: ":443", Name: "www.example.test", Ports: "30000-30099", Obfs: hexes(16), Forms: []string{"whole", "stun", "dns"}},
			{Type: InboundReality, Listen: ":8443", Target: "www.example.test:443", Forms: []string{"whole"}},
			{Type: InboundXHTTP, Listen: ":2053", Host: "h2.example.test", Path: "/" + hexes(8), HTTP3: true, HTTP3First: []string{"stun", "dns", "whole"}, Forms: forms},
			{Type: InboundSSH, Listen: ":2222", User: "ubuntu", Secret: hexes(16)},
			{Type: InboundScrambled, Listen: ":49400", Secret: hexes(16), Forms: []string{"whole", "uneven"}},
			{Type: InboundDNS, Listen: "203.0.113.7:53", Zone: "t.example.test", Stealth: true},
			{Type: InboundTURN, Listen: ":3478", Secret: hexes(16)},
		}
	}
	files := map[string]*File{
		"as the project's own": {Address: "203.0.113.7", Inbounds: ways("whole", "decoy", "oob", "split", "disorder", "records")},
		"every form":           {Address: "203.0.113.7", Inbounds: ways()},
		"at a name":            {Address: "vpn.example.test", Inbounds: ways("whole")},
		"at IPv6":              {Address: "2001:db8::7", Inbounds: ways("whole")},
		"straight": {Address: "203.0.113.7", Inbounds: []Inbound{
			{Type: InboundTLS, Listen: ":443", Name: "www.example.test"},
			{Type: InboundTLS, Listen: ":8443", Forms: []string{"pieces", "sni"}, Fingerprint: "safari"},
			{Type: InboundXHTTP, Listen: ":2053", Name: "www.example.test", Path: "/" + hexes(8), Mode: "stream-up", HTTP3: true},
			{Type: InboundXHTTP, Listen: ":80", Path: "/" + hexes(8), Plain: true},
			{Type: InboundReality, Listen: ":2087", Target: "www.example.test:443", Fingerprint: "firefox"},
		}},
		"one way":          {Address: "203.0.113.7", Inbounds: []Inbound{{Type: InboundScrambled, Listen: ":49400", Secret: hexes(16)}}},
		"names of its own": {Address: "203.0.113.7", Inbounds: ways(), CDN: hellos.Given{Settings: hellos.Settings{Names: []string{"www.example.test", "static.example.test"}, TTL: 9, Forms: []string{"decoy", "oob"}}, By: map[string]hellos.Settings{"432-11": {Names: []string{"a.example.test"}}}, DNS: []string{"one.example.test", "two.example.test"}}},
		"on the loopback":  {Address: "203.0.113.7", Exit: Exit{Mode: ModePipe}, Inbounds: []Inbound{{Type: InboundDNS, Listen: ":53", Zone: "t.example.test", Resolvers: []string{"203.0.113.53", "https://203.0.113.54/dns-query"}, Record: "aaaa"}}},
	}
	hosts := *files["as the project's own"]
	hosts.Inbounds = append([]Inbound(nil), hosts.Inbounds...)
	hosts.Inbounds[0].Hosts = []WayHost{{Name: "cdn-2.example.test"}, {Name: "cdn-3.example.test", Address: "203.0.113.30"}}
	files["more hosts"] = &hosts
	for _, f := range files {
		for i, in := range f.Inbounds {
			if !in.viaCDN() && in.Type != InboundDNS && in.Type != InboundTURN {
				f.Inbounds[i].Address = f.Address
			}
		}
	}
	return files
}

// linkProfile is the profile a user's link of a server like f holds.
func linkProfile(t *testing.T, f *File) config.Profile {
	t.Helper()
	private, public, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pins := map[int][]byte{}
	for i, in := range f.Inbounds {
		if in.Type == InboundSSH || in.Type == InboundWebRTC || in.hasCertificate() {
			pins[i] = bytes.Repeat([]byte{byte(i), 0x5a, 0xc3, 0x0f}, 8)
		}
	}
	sealed := make([]byte, 71)
	rand.Read(sealed)
	ech := map[string][]byte{"cdn.example.test": sealed, "h2.example.test": sealed}
	p, err := UserProfile(f, public, pins, ech, &User{Name: "ali", Key: FormatKey(private)})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A short link holds what the link holds, to the letter, for every kind of way in every form,
// and is about half as long; and a server's link stays as every client reads it.
func TestShortLinks(t *testing.T) {
	for name, f := range linkFiles() {
		p := linkProfile(t, f)
		link, err := config.EncodeLink(p)
		if err != nil {
			t.Fatal(err)
		}
		short, err := sharelink.Short(link)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := config.DecodeLink(link)
		got, err := config.DecodeLink(short)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v\n%+v\nwant\n%+v", name, err, got, want)
		}
		if !bytes.Equal(config.WaysTag(got.Chains), config.WaysTag(p.Chains)) {
			t.Errorf("%s: its ways are taken for others", name)
		}
		t.Logf("%-22s %2d ways: %4d characters, short %4d", name, len(p.Chains), len(link), len(short))
		if len(short) >= len(link)*3/4 {
			t.Errorf("%s: %d characters, short %d", name, len(link), len(short))
		}
		if again, err := sharelink.Short(short); err != nil || again != short {
			t.Errorf("%s: shortened again: %v, %v", name, again == short, err)
		}
	}
	p := linkProfile(t, linkFiles()["one way"])
	link, _ := config.EncodeLink(p)
	short, _ := sharelink.Short(link)
	for _, l := range []string{link, short} {
		if got, err := sharelink.Profile(l); err != nil || !strings.Contains(string(got), p.ID) {
			t.Errorf("the profile in a link: %s, %v", got, err)
		}
	}
	if _, err := sharelink.Short("novra://nonsense"); err == nil {
		t.Error("a link that is none")
	}
	if _, err := sharelink.Profile("novra://nonsense"); err == nil {
		t.Error("a link that is none")
	}
}

// A user connects with the short link as with the other.
func TestAShortLinkConnects(t *testing.T) {
	s := startServer(t, func(f *File) { f.Inbounds = f.Inbounds[:1] })
	link, err := s.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	short, err := sharelink.Short(link)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(short, config.LinkScheme+"B") || len(short) >= len(link) {
		t.Errorf("a link of %d characters, short %d: %.12s", len(link), len(short), short)
	}
	ch, err := connect(t, short, 0)
	if err != nil {
		t.Fatal(err)
	}
	ch.Close()
}
