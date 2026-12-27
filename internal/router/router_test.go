// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/iprodev/novracore/internal/transport"
)

func addr(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNoRules(t *testing.T) {
	var none *Router
	if d := none.Route("tcp", addr(t, "example.com:443")); d.Action != Tunnel || d.Why != "default" {
		t.Errorf("no router: %+v", d)
	}
	if none.Names() {
		t.Error("no router asks for names")
	}
	r, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, dst := range []string{"example.com:443", "example.ir:443", "10.0.0.1:80", "2.144.0.1:443", "[::1]:53"} {
		if d := r.Route("tcp", addr(t, dst)); d.Action != Tunnel || d.Why != "default" {
			t.Errorf("%s with no rules: %+v", dst, d)
		}
	}
	if !(Config{}).Empty() || !(Config{Default: Tunnel}).Empty() || (Config{Default: Direct}).Empty() || (Config{Direct: []string{"iran"}}).Empty() {
		t.Error("Empty")
	}
}

// The short way: the destinations inside Iran are reached directly, the
// rest through the tunnel.
func TestDomesticBypass(t *testing.T) {
	r, err := New(Config{Direct: []string{ListIran, ListPrivate}})
	if err != nil {
		t.Fatal(err)
	}
	for dst, want := range map[string]Decision{
		"example.ir:443":             {Action: Direct, Why: "list ir"},
		"www.bank.co.ir:443":         {Action: Direct, Why: "list ir"},
		"2.144.0.1:443":              {Action: Direct, Why: "list ir"},
		"example.com:443":            {Action: Tunnel, Why: "default"},
		"1.1.1.1:443":                {Action: Tunnel, Why: "default"},
		"192.168.1.1:80":             {Action: Direct, Why: "list private"},
		"localhost:8080":             {Action: Direct, Why: "list private"},
		"[fe80::1]:80":               {Action: Direct, Why: "list private"},
		"[2606:4700:4700::1111]:443": {Action: Tunnel, Why: "default"},
	} {
		if got := r.Route("tcp", addr(t, dst)); got != want {
			t.Errorf("%s: %+v, want %+v", dst, got, want)
		}
	}
	if !r.Names() {
		t.Error("the list of Iran has names")
	}
}

func TestRules(t *testing.T) {
	dir := t.TempDir()
	work := filepath.Join(dir, "work.txt")
	if err := os.WriteFile(work, []byte("intranet.example\n10.20.0.0/16\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(`{
		"rules": [
			{"domain": ["ads.example.com"], "action": "block"},
			{"domain_suffix": ["example.com", ".example.org"], "ip": ["198.51.100.0/24", "2001:db8::/32"], "action": "tunnel"},
			{"network": "udp", "port": ["443"], "action": "block"},
			{"list": ["work"], "port": ["22", "8000-8100"], "action": "direct"},
			{"list": ["iran"], "network": "tcp", "action": "direct"},
			{"ip": ["203.0.113.7"], "action": "block"}
		],
		"lists": {"work": `+quoted(work)+`},
		"default": "direct"
	}`), &cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		network, dst string
		want         Decision
	}{
		{"tcp", "ads.example.com:443", Decision{Action: Block, Why: "rule 1"}},
		{"tcp", "sub.ads.example.com:443", Decision{Action: Tunnel, Why: "rule 2"}}, // domain fits as it is, not what is under it
		{"tcp", "example.com:80", Decision{Action: Tunnel, Why: "rule 2"}},
		{"tcp", "www.example.org:80", Decision{Action: Tunnel, Why: "rule 2"}},
		{"tcp", "198.51.100.200:25", Decision{Action: Tunnel, Why: "rule 2"}},
		{"udp", "[2001:db8::5]:443", Decision{Action: Tunnel, Why: "rule 2"}}, // the first that fits decides
		{"udp", "other.test:443", Decision{Action: Block, Why: "rule 3"}},
		{"tcp", "other.test:443", Decision{Action: Direct, Why: "default"}},
		{"udp", "other.test:53", Decision{Action: Direct, Why: "default"}},
		{"tcp", "wiki.intranet.example:22", Decision{Action: Direct, Why: "rule 4"}},
		{"tcp", "10.20.1.1:8050", Decision{Action: Direct, Why: "rule 4"}},
		{"tcp", "10.20.1.1:8101", Decision{Action: Direct, Why: "default"}},
		{"tcp", "example.ir:80", Decision{Action: Direct, Why: "rule 5"}},
		{"udp", "example.ir:53", Decision{Action: Direct, Why: "default"}},
		{"udp", "203.0.113.7:9", Decision{Action: Block, Why: "rule 6"}},
		{"udp", "203.0.113.8:9", Decision{Action: Direct, Why: "default"}},
		// A name is compared with names, an address with addresses.
		{"tcp", "EXAMPLE.com:80", Decision{Action: Tunnel, Why: "rule 2"}},
	} {
		if got := r.Route(c.network, addr(t, c.dst)); got != numbered(c.want) {
			t.Errorf("%s %s: %+v, want %+v", c.network, c.dst, got, c.want)
		}
	}
}

// numbered is a decision with the number of the rule that Why names.
func numbered(d Decision) Decision {
	if n, ok := strings.CutPrefix(d.Why, "rule "); ok {
		d.Rule, _ = strconv.Atoi(n)
	}
	return d
}

// quoted returns s as a JSON string.
func quoted(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// A destination that came as an address, and whose name was found in what
// the application sent, is decided by either.
func TestRouteNamed(t *testing.T) {
	r, err := New(Config{Rules: []Rule{
		{Domain: []string{"blocked.example"}, Action: Block},
		{IP: []string{"192.0.2.0/24"}, Action: Tunnel},
	}, Direct: []string{ListIran}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dst, name string
		want      Decision
	}{
		{"1.1.1.1:443", "example.ir", Decision{Action: Direct, Why: "list ir"}},
		{"1.1.1.1:443", "Example.IR.", Decision{Action: Direct, Why: "list ir"}},
		{"1.1.1.1:443", "example.com", Decision{Action: Tunnel, Why: "default"}},
		{"1.1.1.1:443", "", Decision{Action: Tunnel, Why: "default"}},
		{"2.144.0.1:443", "example.com", Decision{Action: Direct, Why: "list ir"}},
		{"2.144.0.1:443", "blocked.example", Decision{Action: Block, Why: "rule 1"}},
		{"192.0.2.1:443", "example.ir", Decision{Action: Tunnel, Why: "rule 2"}},
		{"192.0.2.1:443", "blocked.example", Decision{Action: Block, Why: "rule 1"}},
		// A destination that is a name already keeps it.
		{"example.com:443", "example.ir", Decision{Action: Tunnel, Why: "default"}},
	} {
		if got := r.RouteNamed("tcp", addr(t, c.dst), c.name); got != numbered(c.want) {
			t.Errorf("%s named %q: %+v, want %+v", c.dst, c.name, got, c.want)
		}
	}
	var none *Router
	if d := none.RouteNamed("tcp", addr(t, "1.1.1.1:443"), "example.ir"); d.Action != Tunnel {
		t.Errorf("no router: %+v", d)
	}
}

func TestNames(t *testing.T) {
	for _, c := range []struct {
		cfg  Config
		want bool
	}{
		{Config{}, false},
		{Config{Rules: []Rule{{IP: []string{"10.0.0.0/8"}, Action: Direct}}}, false},
		{Config{Rules: []Rule{{Port: []string{"25"}, Action: Block}}}, false},
		{Config{Rules: []Rule{{Domain: []string{"example.com"}, Action: Block}}}, true},
		{Config{Rules: []Rule{{DomainSuffix: []string{"example.com"}, Action: Block}}}, true},
		{Config{Rules: []Rule{{List: []string{ListPrivate}, Action: Direct}}}, true},
		{Config{Direct: []string{ListIran}}, true},
		// Nothing at an address on the internet is known by a local name.
		{Config{Server: true, Rules: []Rule{{List: []string{ListPrivate}, Action: Block}}}, false},
		{Config{Server: true, Rules: []Rule{{Domain: []string{"localhost", "domain:nas.local"}, DomainSuffix: []string{"home.arpa"}, Action: Block}}}, false},
		{Config{Server: true, Rules: []Rule{{List: []string{ListPrivate}, DomainSuffix: []string{"example.com"}, Action: Block}}}, true},
		{Config{Server: true, Rules: []Rule{{List: []string{ListPrivate}, Action: Block}, {Domain: []string{"keyword:local"}, Action: Block}}}, true},
		{Config{Server: true, Rules: []Rule{{Domain: []string{"dotless:nas"}, Action: Block}}}, true},
	} {
		r, err := New(c.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if r.Names() != c.want {
			t.Errorf("%+v: Names() = %v", c.cfg, r.Names())
		}
	}
}

// A rule that names the whole of what is not on the internet, or some of it.
func TestLocal(t *testing.T) {
	for _, c := range []struct {
		rule      Rule
		all, some bool
	}{
		{Rule{List: []string{"ir", ListPrivate}}, true, true},
		{Rule{IP: []string{"203.0.113.0/24", "geoip:private"}, Port: []string{"25"}}, true, true},
		{Rule{IP: []string{"203.0.113.7", "10.8.0.0/24"}}, false, true},
		{Rule{IP: []string{"fd00::1"}}, false, true},
		{Rule{DomainSuffix: []string{"example.com", "office.local"}}, false, true},
		{Rule{Domain: []string{"localhost"}}, false, true},
		{Rule{Domain: []string{"full:Printer.home.arpa"}}, false, true},
		{Rule{Domain: []string{"geosite:private"}}, false, true},
		{Rule{IP: []string{"!geoip:private"}}, false, false},
		{Rule{IP: []string{"0.0.0.0/1"}}, false, false}, // from one of its networks to another
		{Rule{IP: []string{"0.0.0.0/0", "::/0", "203.0.113.0/24", "geoip:ir"}}, false, false},
		{Rule{Domain: []string{"keyword:local", "dotless:nas", "regexp:local$", "geosite:ir", "local.example.com"}, List: []string{"ir"}}, false, false},
		{Rule{Protocol: []string{"bittorrent"}}, false, false},
	} {
		if all, some := c.rule.Local(); all != c.all || some != c.some {
			t.Errorf("%+v: %v, %v; want %v, %v", c.rule, all, some, c.all, c.some)
		}
	}
}

func TestInvalid(t *testing.T) {
	many := make([]Rule, maxRules+1)
	for i := range many {
		many[i] = Rule{Port: []string{"1"}, Action: Block}
	}
	for name, c := range map[string]struct {
		cfg  Config
		want string
	}{
		"default":         {Config{Default: "drop"}, "default"},
		"no action":       {Config{Rules: []Rule{{Domain: []string{"example.com"}}}}, "rules[0]: action: missing"},
		"action":          {Config{Rules: []Rule{{Domain: []string{"example.com"}, Action: "allow"}}}, "rules[0]: action"},
		"empty":           {Config{Rules: []Rule{{Action: Block}}}, "names nothing"},
		"network":         {Config{Rules: []Rule{{Network: "icmp", Action: Block}}}, "network"},
		"domain":          {Config{Rules: []Rule{{Port: []string{"1"}, Action: Block}, {Domain: []string{"exa mple.com"}, Action: Block}}}, "rules[1]: domain"},
		"suffix":          {Config{Rules: []Rule{{DomainSuffix: []string{"1.2.3.4"}, Action: Block}}}, "domain_suffix"},
		"ip":              {Config{Rules: []Rule{{IP: []string{"example.com"}, Action: Block}}}, "ip"},
		"prefix":          {Config{Rules: []Rule{{IP: []string{"10.0.0.0/40"}, Action: Block}}}, "ip"},
		"port":            {Config{Rules: []Rule{{Port: []string{"http"}, Action: Block}}}, "port"},
		"port zero":       {Config{Rules: []Rule{{Port: []string{"0"}, Action: Block}}}, "port"},
		"port range":      {Config{Rules: []Rule{{Port: []string{"90-80"}, Action: Block}}}, "port"},
		"port too large":  {Config{Rules: []Rule{{Port: []string{"65536"}, Action: Block}}}, "port"},
		"list":            {Config{Rules: []Rule{{List: []string{"work"}, Action: Direct}}}, `there is no list "work"`},
		"direct":          {Config{Direct: []string{"work"}}, `direct: there is no list "work"`},
		"list name":       {Config{Lists: map[string]string{"My List": "/x"}}, "lists"},
		"list of novra's": {Config{Lists: map[string]string{"iran": "/x"}}, "comes with Novra"},
		"list no file":    {Config{Lists: map[string]string{"work": ""}}, "no file"},
		"too many":        {Config{Rules: many}, "more than"},
	} {
		err := c.cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := New(c.cfg); err == nil {
			t.Errorf("%s: a router was made", name)
		}
	}

	// A list of the user's is read when the router is made, not when
	// the settings are checked: the file may not be there yet.
	missing := Config{Direct: []string{"work"}, Lists: map[string]string{"work": filepath.Join(t.TempDir(), "missing.txt")}}
	if err := missing.Validate(); err != nil {
		t.Errorf("a list whose file is missing does not validate: %v", err)
	}
	if _, err := New(missing); err == nil || !strings.Contains(err.Error(), `list "work"`) {
		t.Errorf("a list whose file is missing: %v", err)
	}
}

func BenchmarkRouteAddress(b *testing.B) {
	r, err := New(Config{Direct: []string{ListIran, ListPrivate}})
	if err != nil {
		b.Fatal(err)
	}
	dst, _ := transport.ParseAddress("185.143.233.1:443")
	b.ReportAllocs()
	for b.Loop() {
		r.Route("tcp", dst)
	}
}

func BenchmarkRouteName(b *testing.B) {
	r, err := New(Config{Direct: []string{ListIran, ListPrivate}})
	if err != nil {
		b.Fatal(err)
	}
	dst, _ := transport.ParseAddress("www.some.long.name.example.com:443")
	b.ReportAllocs()
	for b.Loop() {
		r.Route("tcp", dst)
	}
}
