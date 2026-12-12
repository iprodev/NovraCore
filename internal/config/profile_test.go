// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const exampleProfile = `{
  "schema": 1,
  "id": "home-dns",
  "name": "Home server over DNS",
  "chains": [
    {
      "exit":    { "type": "relay" },
      "session": { "type": "noise-kcp", "server_key": "b64key" },
      "wire":    { "type": "dns", "profile": "native", "zone": "t.example.com", "record": "TXT" },
      "carrier": { "type": "dns", "resolvers": ["udp://10.0.0.1:53"] }
    },
    {
      "exit":    { "type": "warp-masque" },
      "carrier": { "type": "direct" }
    }
  ]
}`

func parseExample(t *testing.T) Profile {
	t.Helper()
	var p Profile
	if err := json.Unmarshal([]byte(exampleProfile), &p); err != nil {
		t.Fatalf("unmarshal example: %v", err)
	}
	return p
}

func TestExampleProfileIsValid(t *testing.T) {
	p := parseExample(t)
	if err := p.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	c := p.Chains[0]
	if c.Exit.Type != "relay" || c.Session.Type != "noise-kcp" || c.Wire.Type != "dns" || c.Carrier.Type != "dns" {
		t.Errorf("stage types not decoded: %+v", c)
	}
	if p.Chains[1].Session != nil || p.Chains[1].Wire != nil {
		t.Errorf("optional stages should be nil in a direct chain")
	}
}

func TestStageOptionsKeepEveryField(t *testing.T) {
	p := parseExample(t)
	var wire struct {
		Type, Profile, Zone, Record string
	}
	if err := json.Unmarshal(p.Chains[0].Wire.Options, &wire); err != nil {
		t.Fatalf("decode wire options: %v", err)
	}
	if wire.Type != "dns" || wire.Profile != "native" || wire.Zone != "t.example.com" || wire.Record != "TXT" {
		t.Errorf("wire options = %+v", wire)
	}
}

func TestStageMarshalRoundTrip(t *testing.T) {
	p := parseExample(t)
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var back Profile
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("Validate after round trip: %v", err)
	}
	if string(back.Chains[0].Session.Options) == "" || back.Chains[0].Session.Type != "noise-kcp" {
		t.Errorf("session lost in round trip: %+v", back.Chains[0].Session)
	}
}

func TestStageMarshalForcesType(t *testing.T) {
	s := Stage{Type: "relay", Options: json.RawMessage(`{"type":"other","x":1}`)}
	out, err := json.Marshal(s)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(out), `"type":"relay"`) || !strings.Contains(string(out), `"x":1`) {
		t.Errorf("Marshal = %s", out)
	}
	for _, opts := range []string{"", "null"} {
		out, err := json.Marshal(Stage{Type: "direct", Options: json.RawMessage(opts)})
		if err != nil || string(out) != `{"type":"direct"}` {
			t.Errorf("Marshal with options %q = %s, %v", opts, out, err)
		}
	}
}

func TestValidateRejects(t *testing.T) {
	tests := map[string]func(p *Profile){
		"schema":          func(p *Profile) { p.Schema = 2 },
		"empty id":        func(p *Profile) { p.ID = "" },
		"uppercase id":    func(p *Profile) { p.ID = "Home" },
		"hyphen edge id":  func(p *Profile) { p.ID = "home-" },
		"long id":         func(p *Profile) { p.ID = strings.Repeat("a", 65) },
		"empty name":      func(p *Profile) { p.Name = "" },
		"no chains":       func(p *Profile) { p.Chains = nil },
		"no exit":         func(p *Profile) { p.Chains[0].Exit = Stage{} },
		"no carrier":      func(p *Profile) { p.Chains[1].Carrier = Stage{} },
		"untyped session": func(p *Profile) { p.Chains[0].Session = &Stage{} },
		"untyped wire":    func(p *Profile) { p.Chains[0].Wire = &Stage{} },
		"wire no session": func(p *Profile) { p.Chains[0].Session = nil },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			p := parseExample(t)
			mutate(&p)
			if err := p.Validate(); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestChainDigest(t *testing.T) {
	var p Profile
	raw := `{"schema":1,"id":"x","name":"x","chains":[
		{"exit":{"type":"warp-wg","endpoint":"1.2.3.4:5","reserved":[1,2,3]},"carrier":{"type":"direct"}},
		{"exit":{"endpoint":"1.2.3.4:5","reserved":[1,2,3],"type":"warp-wg"},"carrier":{"type":"direct"}},
		{"exit":{"type":"warp-wg","endpoint":"1.2.3.4:6","reserved":[1,2,3]},"carrier":{"type":"direct"}},
		{"exit":{"type":"warp-wg","endpoint":"1.2.3.4:5","reserved":[1,2,3]},"via":[{"type":"relay"}],"carrier":{"type":"direct"}}
	]}`
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	a, b, c, d := p.Chains[0].Digest(), p.Chains[1].Digest(), p.Chains[2].Digest(), p.Chains[3].Digest()
	// The same configuration, however its fields were ordered, is the
	// same chain; any change makes another.
	if len(a) != 16 || a != b || a == c || a == d || c == d {
		t.Errorf("digests %q %q %q %q", a, b, c, d)
	}
}

// A profile may have ways turned off, but not all of them.
func TestWaysTurnedOff(t *testing.T) {
	p := Profile{Schema: SchemaVersion, ID: "p", Name: "p", Chains: []Chain{
		{Exit: Stage{Type: "relay"}, Carrier: Stage{Type: "direct"}, Off: true},
		{Exit: Stage{Type: "socks5"}, Carrier: Stage{Type: "direct"}},
	}}
	if err := p.Validate(); err != nil {
		t.Fatalf("one way off: %v", err)
	}
	p.Chains[1].Off = true
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "turned off") {
		t.Errorf("every way off: %v", err)
	}
}

// The chains over DNS, the DNS carrier or the session Novra servers speak
// over it, go last; the order among the others and among those kept.
func TestDNSLast(t *testing.T) {
	st := func(typ string) Stage { return Stage{Type: typ, Options: json.RawMessage(`{}`)} }
	session := func(typ string) *Stage { s := st(typ); return &s }
	chains := []Chain{
		{Exit: st("warp-masque"), Session: session("relay"), Carrier: st("dns")},
		{Exit: st("relay"), Session: session("tls"), Carrier: st("direct")},
		{Exit: st("relay"), Session: session("noise-kcp"), Carrier: st("direct")},
		{Exit: st("relay"), Session: session("quic"), Carrier: st("direct")},
	}
	for i, want := range []bool{true, false, true, false} {
		if got := chains[i].OverDNS(); got != want {
			t.Errorf("chain %d over DNS: %v", i, got)
		}
	}
	if got := DNSLast(chains, []int{2, 0, 3, 1}); !slices.Equal(got, []int{3, 1, 2, 0}) {
		t.Errorf("DNSLast: %v", got)
	}
	if got := DNSLast(chains, nil); len(got) != 0 {
		t.Errorf("DNSLast of nothing: %v", got)
	}
}
