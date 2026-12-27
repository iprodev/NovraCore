// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func addrs(t *testing.T, list ...string) (out []netip.Addr) {
	t.Helper()
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

// A server's rules may ask who wants a destination, where from, by which way, and what an
// HTTP request says; a rule fits where all it asks is so.
func TestRulesOfAServer(t *testing.T) {
	rules := []Rule{
		{RuleTag: "one of them", User: []string{"ali", "regexp:^shop-[0-9]+$"}, Domain: []string{"domain:a.test"}, Action: Block},
		{SourceIP: []string{"192.0.2.0/24", "!geoip:ir", "!198.51.100.0/24"}, Domain: []string{"domain:b.test"}, Action: Block},
		{InboundTag: []string{"ssh", "tls:8443"}, Domain: []string{"domain:c.test"}, Action: Block},
		{Attrs: map[string]string{":method": "POST", "User-Agent": "(?i)curl"}, Port: []string{"80"}, Action: Block},
		{User: []string{"sara"}, Action: Block},
	}
	r, err := New(Config{Server: true, Default: Direct, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	if !r.AsksWho() || !r.Attrs(80) || r.Attrs(443) || r.Protocols() {
		t.Errorf("what it asks: who %v, attrs %v and %v, protocols %v", r.AsksWho(), r.Attrs(80), r.Attrs(443), r.Protocols())
	}
	post := map[string]string{":method": "POST", ":path": "/x", "user-agent": "Curl/8"}
	for name, c := range map[string]struct {
		q    Query
		dst  string
		rule int
	}{
		"a user":                             {Query{User: "ali"}, "www.a.test:443", 1},
		"a user by an expression":            {Query{User: "shop-12"}, "a.test:443", 1},
		"another user":                       {Query{User: "alireza"}, "a.test:443", 0},
		"nobody that is known":               {Query{}, "a.test:443", 0},
		"the user, another destination":      {Query{User: "ali"}, "other.test:443", 0},
		"from a prefix":                      {Query{Sources: addrs(t, "192.0.2.7")}, "b.test:443", 2},
		"from neither of those it may not":   {Query{Sources: addrs(t, "203.0.113.7")}, "b.test:443", 2},
		"from one of those it may not":       {Query{Sources: addrs(t, "198.51.100.7")}, "b.test:443", 0},
		"from the other":                     {Query{Sources: addrs(t, "2.144.0.1")}, "b.test:443", 0},
		"from two places":                    {Query{Sources: addrs(t, "2.144.0.1", "192.0.2.7")}, "b.test:443", 2},
		"from where, nobody knows":           {Query{}, "b.test:443", 0},
		"by a way":                           {Query{Inbounds: []string{"ssh", "ssh:22"}}, "c.test:443", 3},
		"by the way on that port":            {Query{Inbounds: []string{"tls", "tls:8443"}}, "c.test:443", 3},
		"by the same way on another":         {Query{Inbounds: []string{"tls", "tls:443"}}, "c.test:443", 0},
		"a request":                          {Query{Attrs: post}, "d.test:80", 4},
		"a request with less in it":          {Query{Attrs: map[string]string{":method": "POST"}}, "d.test:80", 0},
		"no request":                         {Query{}, "d.test:80", 0},
		"the user alone":                     {Query{User: "sara"}, "203.0.113.5:9", 5},
		"the user alone, and a rule before":  {Query{User: "sara", Inbounds: []string{"ssh"}}, "c.test:443", 3},
		"the user alone, over whatever else": {Query{User: "sara", Network: "udp"}, "[2001:db8::1]:53", 5},
	} {
		c.q.Dst = addr(t, c.dst)
		if c.q.Network == "" {
			c.q.Network = "tcp"
		}
		d := r.Decide(context.Background(), c.q)
		if d.Rule != c.rule || (d.Action == Block) != (c.rule > 0) {
			t.Errorf("%s: %+v, want rule %d", name, d, c.rule)
		}
		if c.rule > 0 && d.RuleTag != rules[c.rule-1].RuleTag {
			t.Errorf("%s: the rule's name is %q", name, d.RuleTag)
		}
	}

	// On a device there is nobody to ask about: such a rule would never fit.
	for name, rule := range map[string]Rule{
		"user": {User: []string{"ali"}}, "source_ip": {SourceIP: []string{"192.0.2.1"}}, "inbound_tag": {InboundTag: []string{"ssh"}},
		"attrs": {Attrs: map[string]string{"host": "x"}}, "webhook": {Port: []string{"80"}, Webhook: &Webhook{URL: "https://hook.test/"}},
	} {
		rule.Action = Block
		if err := (Config{Rules: []Rule{rule}}).Validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s on a device: %v", name, err)
		}
	}
	for name, rule := range map[string]Rule{
		"a bad expression for a user":  {User: []string{"regexp:("}},
		"no user":                      {User: []string{""}},
		"a bad address":                {SourceIP: []string{"!nowhere"}},
		"a list that is not there":     {SourceIP: []string{"geoip:nowhere"}},
		"a way with a bad port":        {InboundTag: []string{"ssh:0"}},
		"a way with ports":             {InboundTag: []string{"ssh:1-9"}},
		"no way":                       {InboundTag: []string{""}},
		"a bad expression in a header": {Attrs: map[string]string{"host": "("}},
		"a header that says nothing":   {Attrs: map[string]string{"host": ""}},
		"a long name":                  {RuleTag: strings.Repeat("a", 200), Port: []string{"80"}},
		"a name and nothing else":      {RuleTag: "a"},
	} {
		rule.Action = Block
		if _, err := New(Config{Server: true, Rules: []Rule{rule}}); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// Of addresses with "!" an address is in none; one that is in another entry fits whatever
// they say, as in Xray: ["!geoip:cn", "!geoip:ru", "geoip:telegram"] is what is of neither
// China nor Russia, and Telegram.
func TestAddressesItMayNotHave(t *testing.T) {
	for name, c := range map[string]struct {
		ip       []string
		fit, not []string
	}{
		"two countries":       {[]string{"!geoip:cn", "geoip:!ru"}, []string{"192.0.2.1", "2.144.0.1"}, []string{"1.0.1.1", "77.88.8.8"}},
		"and one of them":     {[]string{"!geoip:cn", "!geoip:ru", "77.88.8.8"}, []string{"192.0.2.1", "77.88.8.8"}, []string{"1.0.1.1", "77.88.8.1"}},
		"a prefix":            {[]string{"!10.0.0.0/8"}, []string{"192.0.2.1", "2001:db8::1"}, []string{"10.1.2.3"}},
		"an address":          {[]string{"!192.0.2.1"}, []string{"192.0.2.2"}, []string{"192.0.2.1"}},
		"not what is not":     {[]string{"!geoip:!ir"}, []string{"2.144.0.1"}, []string{"192.0.2.1"}},
		"what is not private": {[]string{"!geoip:private"}, []string{"192.0.2.1"}, []string{"192.168.1.1", "10.0.0.1", "fd00::1"}},
	} {
		r, err := New(Config{Default: Direct, Rules: []Rule{{IP: c.ip, Action: Block}}})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for want, list := range map[Action][]string{Block: c.fit, Direct: c.not} {
			for _, a := range list {
				if d := r.Route("tcp", addr(t, net.JoinHostPort(a, "443"))); d.Action != want {
					t.Errorf("%s: %s: %s, want %s", name, a, d.Action, want)
				}
			}
		}
	}
}

// A rule for names and for addresses fits either, and with DomainAndIP what is of both.
func TestDomainAndIP(t *testing.T) {
	found := []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	look := func(_ context.Context, name string) ([]netip.Addr, error) {
		if name == "both.a.test" || name == "other.test" {
			return found, nil
		}
		return nil, errors.New("no such name")
	}
	for _, both := range []bool{false, true} {
		for _, strategy := range []string{AsIs, IPIfNonMatch, IPOnDemand} {
			r, err := New(Config{Default: Direct, DomainStrategy: strategy, Rules: []Rule{
				{Domain: []string{"domain:a.test"}, IP: []string{"192.0.2.0/24"}, DomainAndIP: both, Action: Block},
			}})
			if err != nil {
				t.Fatal(err)
			}
			r = r.WithResolver(look)
			looks := strategy != AsIs
			for _, c := range []struct {
				dst, name string
				want      bool
			}{
				{"192.0.2.1:443", "www.a.test", true},
				{"192.0.2.1:443", "b.test", !both},
				{"192.0.2.1:443", "", !both},
				{"198.51.100.1:443", "www.a.test", !both},
				{"198.51.100.1:443", "b.test", false},
				{"both.a.test:443", "", !both || looks},
				{"gone.a.test:443", "", !both},
				{"other.test:443", "", !both && looks},
			} {
				if d := r.RouteNamed("tcp", addr(t, c.dst), c.name); (d.Action == Block) != c.want {
					t.Errorf("both %v, %s: %s named %q: %+v", both, strategy, c.dst, c.name, d)
				}
			}
		}
	}
	// Where a rule has one of the two alone, there is nothing else to ask for.
	r, err := New(Config{Default: Direct, Rules: []Rule{{Domain: []string{"domain:a.test"}, DomainAndIP: true, Action: Block}}})
	if err != nil {
		t.Fatal(err)
	}
	if d := r.Route("tcp", addr(t, "a.test:443")); d.Action != Block {
		t.Errorf("names alone: %+v", d)
	}
}

// "dotless:" is a part of a name that has no dot, as machines on a local network have.
func TestDotless(t *testing.T) {
	r, err := New(Config{Rules: []Rule{{Domain: []string{"dotless:PC-"}, Action: Block}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"pc-ali": true, "mypc-ali": true, "pc-ali.test": false, "nas": false} {
		if d := r.Route("tcp", addr(t, name+":443")); (d.Action == Block) != want {
			t.Errorf("%s: %+v", name, d)
		}
	}
	for _, bad := range []string{"dotless:", "dotless:a.b"} {
		if (Config{Rules: []Rule{{Domain: []string{bad}, Action: Block}}}).Validate() == nil {
			t.Errorf("%s was taken", bad)
		}
	}
}

// A rule for "tcp,udp" fits everything, and says so.
func TestARuleForEverything(t *testing.T) {
	r, err := New(Config{Default: Direct, Rules: []Rule{{Network: "tcp,udp", Action: Block}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"tcp", "udp"} {
		if d := r.Route(network, addr(t, "a.test:443")); d.Action != Block {
			t.Errorf("%s: %+v", network, d)
		}
	}
}

// What a request says is read from its head, as far as that is there.
func TestAttrs(t *testing.T) {
	whole := "GET /a/b?c=d HTTP/1.1\r\nHost: example.test:8080\r\nAccept: text/html\r\naccept:*/*\r\nnonsense\r\nX-Empty:\r\n\r\nbody: no\r\n"
	want := map[string]string{":method": "GET", ":path": "/a/b?c=d", "host": "example.test:8080", "accept": "text/html, */*", "x-empty": ""}
	if got := Attrs([]byte(whole)); !maps.Equal(got, want) {
		t.Errorf("read %v, want %v", got, want)
	}
	if got := Attrs([]byte(whole[:60])); !maps.Equal(got, map[string]string{":method": "GET", ":path": "/a/b?c=d", "host": "example.test:8080"}) {
		t.Errorf("of a part: %v", got)
	}
	for _, other := range []string{"", "GE", "\x16\x03\x01\x02\x00", "SSH-2.0-x\r\n", "GET /cut"} {
		if got := Attrs([]byte(other)); len(got) != 0 {
			t.Errorf("%q: %v", other, got)
		}
	}
	if got := Attrs([]byte("GET / HTTP/1.1\r\n")); !maps.Equal(got, map[string]string{":method": "GET", ":path": "/"}) {
		t.Errorf("a first line: %v", got)
	}
}

// Where a rule asks for a request's headers it is read to the end of its head; what is no
// request, and what is asked for a name alone, waits for no more than the name.
func TestReadFirstToTheEndOfAHead(t *testing.T) {
	read := func(head bool, pieces ...string) (string, string, time.Duration) {
		app, far := net.Pipe()
		defer app.Close()
		defer far.Close()
		go func() {
			for i, p := range pieces {
				if i > 0 {
					time.Sleep(30 * time.Millisecond)
				}
				if _, err := io.WriteString(app, p); err != nil {
					return
				}
			}
		}()
		began := time.Now()
		first, name := ReadFirst(far, 300*time.Millisecond, head)
		return string(first), name, time.Since(began)
	}
	one, two := "GET / HTTP/1.1\r\nHost: example.test\r\n", "Accept: text/html\r\n\r\n"
	if first, name, _ := read(false, one, two); first != one || name != "example.test" {
		t.Errorf("for a name: %q, %q", first, name)
	}
	first, name, took := read(true, one, two)
	if first != one+two || name != "example.test" || took > 200*time.Millisecond {
		t.Errorf("for the head: %q, %q after %v", first, name, took)
	}
	if first, name, took := read(true, one); first != one || name != "example.test" || took < 300*time.Millisecond {
		t.Errorf("a head that does not end: %q, %q after %v", first, name, took)
	}
	if first, _, took := read(true, "SSH-2.0-x\r\n"); first != "SSH-2.0-x\r\n" || took > 200*time.Millisecond {
		t.Errorf("no request: %q after %v", first, took)
	}
	if first, _, _ := read(true, fmt.Sprintf("GET /%s", strings.Repeat("a", SniffLimit+10))); len(first) > SniffLimit+20 {
		t.Errorf("a head without end: %d bytes", len(first))
	}
}
