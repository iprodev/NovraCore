// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/iprodev/novracore/internal/geo"
)

// geoDir makes a directory with a geosite.dat, a geoip.dat and two files
// for ext:.
func geoDir(t *testing.T) geo.Files {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("geosite.dat", geo.WriteSites([]string{"mine"}, map[string][]geo.Domain{"mine": {
		{Type: geo.Full, Value: "ads.mine.test", Attrs: []string{"ads"}},
		{Type: geo.Suffix, Value: "mine.test"},
	}}))
	write("geoip.dat", geo.WriteIPs([]string{"mine"}, map[string][]netip.Prefix{"mine": {netip.MustParsePrefix("198.51.100.0/24")}}))
	write("own.dat", geo.WriteSites([]string{"work"}, map[string][]geo.Domain{"work": {{Type: geo.Suffix, Value: "work.test"}}}))
	write("ownip.dat", geo.WriteIPs([]string{"office"}, map[string][]netip.Prefix{"office": {netip.MustParsePrefix("2001:db8:1::/48")}}))
	return geo.Files{Dir: dir}
}

// Names and addresses written as Xray writes them fit as Xray has them fit.
func TestXrayEntries(t *testing.T) {
	r, err := NewWith(Config{Rules: []Rule{
		{Domain: []string{"full:a.example.com"}, Action: Block},
		{Domain: []string{"domain:example.org"}, Action: Direct},
		{Domain: []string{"keyword:tracker"}, Action: Block},
		{Domain: []string{`regexp:^cdn[0-9]+\.example\.net$`}, Action: Direct},
		{Domain: []string{"geosite:MINE@ads"}, Action: Block},
		{Domain: []string{"geosite:mine@!ads"}, Action: Direct},
		{Domain: []string{"ext:own.dat:work"}, Outbound: "office"},
		{IP: []string{"geoip:mine"}, Protocol: []string{"bittorrent"}, Action: Block},
		{IP: []string{"geoip:private"}, Action: Direct},
		{IP: []string{"ext:ownip.dat:office"}, Action: Tunnel, Outbound: "office"},
		{IP: []string{"geoip:!mine"}, Network: "udp", Port: []string{"53"}, Action: Direct},
	}}, Options{Geo: geoDir(t)})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		network, dst, protocol string
		want                   Decision
	}{
		{"tcp", "a.example.com:443", "", Decision{Action: Block, Why: "rule 1"}},
		{"tcp", "b.a.example.com:443", "", Decision{Action: Tunnel, Why: "default"}},
		{"tcp", "example.org:443", "", Decision{Action: Direct, Why: "rule 2"}},
		{"tcp", "www.example.org:443", "", Decision{Action: Direct, Why: "rule 2"}},
		{"tcp", "notexample.org:443", "", Decision{Action: Tunnel, Why: "default"}},
		{"tcp", "x.tracker-cdn.example:443", "", Decision{Action: Block, Why: "rule 3"}},
		{"tcp", "cdn42.example.net:443", "", Decision{Action: Direct, Why: "rule 4"}},
		{"tcp", "cdn.example.net:443", "", Decision{Action: Tunnel, Why: "default"}},
		{"tcp", "ads.mine.test:443", "", Decision{Action: Block, Why: "rule 5"}},
		{"tcp", "www.mine.test:443", "", Decision{Action: Direct, Why: "rule 6"}},
		{"tcp", "git.work.test:22", "", Decision{Action: Tunnel, Outbound: "office", Why: "rule 7"}},
		{"tcp", "198.51.100.9:6881", "bittorrent", Decision{Action: Block, Why: "rule 8"}},
		{"tcp", "198.51.100.9:443", "tls", Decision{Action: Tunnel, Why: "default"}},
		{"tcp", "192.168.0.1:80", "", Decision{Action: Direct, Why: "rule 9"}},
		{"tcp", "[2001:db8:1::5]:443", "", Decision{Action: Tunnel, Outbound: "office", Why: "rule 10"}},
		{"udp", "192.0.2.1:53", "", Decision{Action: Direct, Why: "rule 11"}},
		{"udp", "198.51.100.1:53", "", Decision{Action: Tunnel, Why: "default"}},
	} {
		got := r.Decide(context.Background(), Query{Network: c.network, Dst: addr(t, c.dst), Protocol: c.protocol})
		if got != numbered(c.want) {
			t.Errorf("%s %s %s: %+v, want %+v", c.network, c.dst, c.protocol, got, c.want)
		}
	}
	if !r.Names() || !r.Sniffs() {
		t.Error("the rules fit by name and by protocol")
	}
	sniffOnly, err := New(Config{Rules: []Rule{{Protocol: []string{"bittorrent"}, Action: Block}}})
	if err != nil {
		t.Fatal(err)
	}
	if sniffOnly.Names() || !sniffOnly.Sniffs() {
		t.Error("a rule that fits by protocol alone")
	}
}

// What the domain strategy asks for is looked up, and only then.
func TestDomainStrategy(t *testing.T) {
	var lookups atomic.Int32
	resolve := func(_ context.Context, name string) ([]netip.Addr, error) {
		lookups.Add(1)
		if name == "near.test" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.7")}, nil
		}
		return nil, nil
	}
	rules := []Rule{
		{Domain: []string{"full:x.test"}, Action: Block},
		{IP: []string{"198.51.100.0/24"}, Action: Direct},
	}
	for _, c := range []struct {
		strategy, dst string
		want          string
		lookups       int32
	}{
		{AsIs, "near.test:443", "default", 0},
		{IPIfNonMatch, "near.test:443", "rule 2", 1},
		{IPIfNonMatch, "far.test:443", "default", 1},
		{IPIfNonMatch, "x.test:443", "rule 1", 0},
		{IPIfNonMatch, "198.51.100.1:443", "rule 2", 0},
		{IPOnDemand, "near.test:443", "rule 2", 1},
		{IPOnDemand, "x.test:443", "rule 1", 0},
	} {
		r, err := New(Config{Rules: rules, DomainStrategy: c.strategy})
		if err != nil {
			t.Fatal(err)
		}
		lookups.Store(0)
		if got := r.WithResolver(resolve).Route("tcp", addr(t, c.dst)).Why; got != c.want {
			t.Errorf("%s %s: %s, want %s", c.strategy, c.dst, got, c.want)
		}
		if n := lookups.Load(); n != c.lookups {
			t.Errorf("%s %s: looked up %d times, not %d", c.strategy, c.dst, n, c.lookups)
		}
		// Without a way to look names up, names are taken as they are.
		if got := r.Route("tcp", addr(t, c.dst)).Why; c.want == "rule 2" && !strings.HasPrefix(c.dst, "198.") && got != "default" {
			t.Errorf("%s %s with nothing to look up with: %s", c.strategy, c.dst, got)
		}
	}
}

// What a router cannot be made of is said, and where.
func TestXrayMistakes(t *testing.T) {
	files := geoDir(t)
	for name, c := range map[string]struct {
		rule Rule
		want string
	}{
		"no such tag":       {Rule{Domain: []string{"geosite:nope"}, Action: Block}, "geosite:nope: the list"},
		"no such ip tag":    {Rule{IP: []string{"geoip:zz"}, Action: Block}, "geoip:zz: the list"},
		"no such prefix":    {Rule{Domain: []string{"suffix:example.com"}, Action: Block}, "is not one of full:"},
		"bad expression":    {Rule{Domain: []string{"regexp:("}, Action: Block}, "regexp:("},
		"empty keyword":     {Rule{Domain: []string{"keyword:"}, Action: Block}, "keyword: is empty"},
		"ext without a tag": {Rule{Domain: []string{"ext:own.dat"}, Action: Block}, "ext:FILE:TAG"},
		"ext not there":     {Rule{Domain: []string{"ext:missing.dat:x"}, Action: Block}, "ext:missing.dat"},
		"ext tag not there": {Rule{Domain: []string{"ext:own.dat:play"}, Action: Block}, "ext:own.dat:play"},
		"blocked outbound":  {Rule{Domain: []string{"full:a.test"}, Action: Block, Outbound: "x"}, "with the action tunnel"},
		"bad outbound":      {Rule{Domain: []string{"full:a.test"}, Outbound: "Not An ID"}, "not a profile's ID"},
		"no action":         {Rule{Domain: []string{"full:a.test"}}, "action: missing"},
		"unknown protocol":  {Rule{Protocol: []string{"ssh"}, Action: Block}, `"ssh" is not tls`},
		"bad attribute":     {Rule{Domain: []string{"geosite:mine@a b"}, Action: Block}, "is not an attribute"},
	} {
		_, err := NewWith(Config{Rules: []Rule{c.rule}}, Options{Geo: files})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// ext: needs a directory to look in.
	if _, err := New(Config{Rules: []Rule{{Domain: []string{"ext:own.dat:work"}, Action: Block}}}); err == nil {
		t.Error("ext: was read with no directory")
	}
}

// The profiles the rules send destinations through are each named once, in
// order.
func TestOutbounds(t *testing.T) {
	c := Config{Rules: []Rule{
		{Domain: []string{"full:a.test"}, Outbound: "b"},
		{Domain: []string{"full:b.test"}, Action: Direct},
		{Domain: []string{"full:c.test"}, Action: Tunnel, Outbound: "a"},
		{Domain: []string{"full:d.test"}, Outbound: "b"},
	}}
	if got := c.Outbounds(); !slices.Equal(got, []string{"b", "a"}) {
		t.Errorf("outbounds: %v", got)
	}
	if err := c.Validate(); err != nil {
		t.Error(err)
	}
}

// An Xray routing is read as Novra can follow it, and what it cannot is
// said.
func TestFromXray(t *testing.T) {
	raw := `{
	  "log": {"loglevel": "warning"},
	  "outbounds": [
	    {"tag": "proxy", "protocol": "vless"},
	    {"tag": "direct", "protocol": "freedom"},
	    {"tag": "block", "protocol": "blackhole"},
	    {"tag": "office", "protocol": "trojan"},
	    {"tag": "out", "protocol": "freedom"}
	  ],
	  "routing": {
	    "domainStrategy": "IPIfNonMatch",
	    "balancers": [{"tag": "b1"}],
	    "rules": [
	      {"type": "field", "inboundTag": ["api"], "outboundTag": "api"},
	      {"type": "field", "domain": ["geosite:category-ads-all"], "outboundTag": "block"},
	      {"type": "field", "domain": ["geosite:cn", "domain:Example.CN", "baidu", "regexp:^a+\\.test$", "dotless:x"], "outboundTag": "direct"},
	      {"type": "field", "ip": ["geoip:cn", "geoip:private", "not-an-ip"], "outboundTag": "out"},
	      {"type": "field", "protocol": ["bittorrent"], "outboundTag": "direct"},
	      {"type": "field", "port": "25, 465-587", "network": "tcp", "outboundTag": "block"},
	      {"type": "field", "domain": ["domain:work.example"], "outboundTag": "office"},
	      {"type": "field", "port": 53, "network": "udp", "outboundTag": "proxy"},
	      {"type": "field", "balancerTag": "b1", "domain": ["full:x.example"]},
	      {"type": "field", "domain": ["full:both.example"], "ip": ["192.0.2.0/24"], "outboundTag": "proxy", "ruleTag": "both"},
	      {"type": "field", "port": "0-65535", "network": "tcp,udp", "outboundTag": "direct"},
	      {"type": "field", "domain": ["full:never.example"], "outboundTag": "block"}
	    ]
	  }
	}`
	c, warn, err := FromXray([]byte(raw), map[string]string{"office": "work-vps"})
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		DomainStrategy: IPIfNonMatch,
		Rules: []Rule{
			{Domain: []string{"geosite:category-ads-all"}, Action: Block},
			{Domain: []string{"geosite:cn", "domain:Example.CN", "keyword:baidu", `regexp:^a+\.test$`, "dotless:x"}, Action: Direct},
			{IP: []string{"geoip:cn", "geoip:private"}, Action: Direct},
			{Protocol: []string{"bittorrent"}, Action: Direct},
			{Port: []string{"25", "465-587"}, Network: "tcp", Action: Block},
			{Domain: []string{"domain:work.example"}, Outbound: "work-vps"},
			{Port: []string{"53"}, Network: "udp", Action: Tunnel},
			{Domain: []string{"full:x.example"}, Action: Tunnel},
			{RuleTag: "both", Domain: []string{"full:both.example"}, IP: []string{"192.0.2.0/24"}, DomainAndIP: true, Action: Tunnel},
			{Port: []string{"1-65535"}, Action: Direct},
			{Domain: []string{"full:never.example"}, Action: Block},
		},
	}
	got, _ := json.Marshal(c)
	wantJSON, _ := json.Marshal(want)
	if string(got) != string(wantJSON) {
		t.Errorf("imported:\n%s\nwant:\n%s", got, wantJSON)
	}
	for _, w := range []string{
		"rule 1 is left out: Novra cannot tell inboundTag",
		`rule 4: "not-an-ip" is neither`,
		`rule 9: balancer "b1"`,
	} {
		if !slices.ContainsFunc(warn, func(s string) bool { return strings.Contains(s, w) }) {
			t.Errorf("no warning %q in %q", w, warn)
		}
	}
	if _, err := New(c); err != nil {
		t.Errorf("the imported routing does not make a router: %v", err)
	}

	// A routing section alone; a rule that fits everything ends the
	// rules and decides what no rule fits.
	c, warn, err = FromXray([]byte(`{"domainStrategy": "AsIs", "rules": [
	  {"domain": ["geosite:ir"], "outboundTag": "direct"},
	  {"network": "tcp,udp", "outboundTag": "block"},
	  {"domain": ["full:a.test"], "outboundTag": "proxy"}]}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Rules) != 1 || c.Default != Block || c.DomainStrategy != "" {
		t.Errorf("routing alone: %+v", c)
	}
	if !slices.ContainsFunc(warn, func(s string) bool { return strings.Contains(s, "never reached") }) {
		t.Errorf("warnings: %q", warn)
	}
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "geosite:ir: the list") {
		t.Errorf("a tag the list does not have: %v", err)
	}

	for name, text := range map[string]string{
		"not json":   `{"routing": `,
		"no routing": `{"outbounds": []}`,
	} {
		if _, _, err := FromXray([]byte(text), nil); err == nil {
			t.Errorf("%s: read", name)
		}
	}
}
