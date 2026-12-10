// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/noise"
)

func TestValidate(t *testing.T) {
	priv, _, _ := noise.GenerateKey()
	good := Config{Zone: "t.example.com", PrivateKey: priv}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := map[string]func(c *Config){
		"zone":            func(c *Config) { c.Zone = "bad..zone" },
		"key":             func(c *Config) { c.PrivateKey = []byte{1} },
		"mode":            func(c *Config) { c.Mode = "bridge" },
		"pipe upstream":   func(c *Config) { c.Mode = ModePipe },
		"relay upstream":  func(c *Config) { c.Upstream = "1.2.3.4:443" },
		"pipe bad target": func(c *Config) { c.Mode, c.Upstream = ModePipe, "nowhere" },
	}
	for name, mutate := range bad {
		c := good
		mutate(&c)
		if err := c.Validate(); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: error = %v, want ErrConfig", name, err)
		}
	}
}

func TestClientProfile(t *testing.T) {
	_, pub, _ := noise.GenerateKey()
	p, err := ClientProfile(LinkOptions{Zone: "T.Example.com", PublicKey: pub, Resolvers: []string{"8.8.8.8"}})
	if err != nil {
		t.Fatal(err)
	}
	c := p.Chains[0]
	if p.ID != "t-example-com" || p.Name != "t.example.com" || c.Exit.Type != "relay" ||
		strings.Contains(string(c.Session.Options), "user_key") {
		t.Errorf("profile = %+v", p)
	}
	if _, err := ClientProfile(LinkOptions{Zone: "t.example.com", PublicKey: pub}); err == nil {
		t.Error("profile without resolvers accepted")
	}
	if _, err := ClientProfile(LinkOptions{Zone: "t.example.com", PublicKey: pub[:5], Resolvers: []string{"8.8.8.8"}}); err == nil {
		t.Error("short public key accepted")
	}
}

// A link carries what was asked for, in the forms a client reads.
func TestLink(t *testing.T) {
	_, pub, _ := GenerateKey()
	link, err := Link(LinkOptions{
		Zone: "t.example.com", PublicKey: pub, Exit: ExitSOCKS5,
		Resolvers: []string{"8.8.8.8", "udp://1.1.1.1:53", "tcp://9.9.9.9", "tls://dns.example#9.9.9.9", "https://1.1.1.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatalf("the link does not decode: %v", err)
	}
	c := p.Chains[0]
	if p.ID != "t-example-com" || c.Exit.Type != "socks5" || !strings.Contains(string(c.Session.Options), FormatKey(pub)) {
		t.Errorf("unexpected profile: %+v", p)
	}
	want := `"resolvers":["8.8.8.8:53","1.1.1.1:53","tcp://9.9.9.9:53","tls://dns.example#9.9.9.9","https://1.1.1.1/dns-query"]`
	if !strings.Contains(string(c.Carrier.Options), want) {
		t.Errorf("carrier options %s, want %s", c.Carrier.Options, want)
	}
	if strings.Contains(string(c.Wire.Options), "stealth") || strings.Contains(string(c.Wire.Options), "record") {
		t.Errorf("wire options %s name what was not asked for", c.Wire.Options)
	}

	link, err = Link(LinkOptions{Zone: "t.example.com", PublicKey: pub, Resolvers: []string{"8.8.8.8"}, Stealth: true, Record: "AAAA"})
	if err != nil {
		t.Fatal(err)
	}
	if p, err := config.DecodeLink(link); err != nil ||
		!strings.Contains(string(p.Chains[0].Wire.Options), `"stealth":true`) ||
		!strings.Contains(string(p.Chains[0].Wire.Options), `"record":"aaaa"`) {
		t.Errorf("a link with stealth and AAAA records: %v, %+v", err, p)
	}
	if _, err := Link(LinkOptions{Zone: "t.example.com", PublicKey: pub, Resolvers: []string{"8.8.8.8"}, Record: "null"}); err == nil {
		t.Error("an unknown record type was accepted")
	}
	// A resolver given by name needs its address.
	_, err = Link(LinkOptions{Zone: "t.example.com", PublicKey: pub, Resolvers: []string{"https://dns.example/dns-query"}})
	if err == nil || !strings.Contains(err.Error(), "needs its IP address") {
		t.Errorf("a resolver by name only: %v", err)
	}
}

// Keys go to text and back, and a private key gives its public one.
func TestKeys(t *testing.T) {
	private, public, err := GenerateKey()
	if err != nil || len(private) != KeySize || len(public) != KeySize {
		t.Fatalf("GenerateKey: %d, %d bytes, %v", len(private), len(public), err)
	}
	if again, err := PublicKey(private); err != nil || FormatKey(again) != FormatKey(public) {
		t.Errorf("PublicKey = %x, %v, want %x", again, err, public)
	}
	if back, err := ParseKey(FormatKey(private)); err != nil || FormatKey(back) != FormatKey(private) {
		t.Errorf("ParseKey(FormatKey(k)) = %x, %v", back, err)
	}
	if _, err := ParseKey("abc"); !errors.Is(err, ErrBadKey) {
		t.Errorf("ParseKey of a short text: %v, want ErrBadKey", err)
	}
}

func TestProfileIDFitsTheSchema(t *testing.T) {
	long := strings.Repeat("abcdefghi.", 15) + "com"
	z, err := dnswire.ParseZone(long)
	if err != nil {
		t.Fatal(err)
	}
	id := profileID(z.String())
	if len(id) > 64 || strings.HasSuffix(id, "-") {
		t.Errorf("profileID(%s) = %q", long, id)
	}
	for in, want := range map[string]string{"Example.COM": "example-com", "203.0.113.7": "203-0-113-7", "": "novra", "مثال.ir": "ir"} {
		if got := profileID(in); got != want {
			t.Errorf("profileID(%q) = %q, want %q", in, got, want)
		}
	}
}
