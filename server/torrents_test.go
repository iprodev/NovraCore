// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// aboutTorrents is a rule for BitTorrent.
func aboutTorrents(outbound string) RoutingRule {
	return RoutingRule{Protocol: []string{"bittorrent"}, Outbound: outbound}
}

// The rule that blocks BitTorrent is put first, and only where there is none about it. A
// routing that a server of core v0.92 or v0.93 gave, which said it apart, is read so too,
// and it is not said apart again.
func TestTheRuleForTorrents(t *testing.T) {
	ads := RoutingRule{Domain: []string{"geosite:category-ads-all"}, Outbound: OutboundBlock}
	quic := RoutingRule{Protocol: []string{"quic"}, Outbound: OutboundBlock}
	some := aboutTorrents(OutboundBlock)
	some.Port = []string{"6881-6889"}
	block := aboutTorrents(OutboundBlock)
	for name, c := range map[string]struct{ rules, want []RoutingRule }{
		"no rule":                {nil, []RoutingRule{block}},
		"others":                 {[]RoutingRule{ads, quic}, []RoutingRule{block, ads, quic}},
		"one, after another":     {[]RoutingRule{ads, block}, []RoutingRule{ads, block}},
		"one for some ports":     {[]RoutingRule{some}, []RoutingRule{some}},
		"one that sends it on":   {[]RoutingRule{aboutTorrents(OutboundDirect)}, []RoutingRule{aboutTorrents(OutboundDirect)}},
		"one through some proxy": {[]RoutingRule{aboutTorrents("pool")}, []RoutingRule{aboutTorrents("pool")}},
	} {
		r := Routing{Rules: c.rules}
		if r.blockTorrents(); !reflect.DeepEqual(r.Rules, c.want) {
			t.Errorf("%s: %+v, want %+v", name, r.Rules, c.want)
		}
		given, _ := json.Marshal(map[string]any{"rules": c.rules, "torrents": "block"})
		var read Routing
		if err := json.Unmarshal(given, &read); err != nil || !reflect.DeepEqual(read.Rules, c.want) {
			t.Errorf("%s, said apart: %+v, %v; want %+v", name, read.Rules, err, c.want)
		}
		if again, _ := json.Marshal(read); strings.Contains(string(again), "torrents") {
			t.Errorf("%s: written as %s", name, again)
		}
	}
	var r Routing
	if err := json.Unmarshal([]byte(`{"default": "direct", "torrents": "allow"}`), &r); err != nil || len(r.Rules) != 0 || !r.torrentsAllowed {
		t.Errorf("allowed, said apart: %+v, %v", r, err)
	}
	for _, bad := range []string{`{"torrents": "some"}`, `{"torrent": "block"}`} {
		if err := json.Unmarshal([]byte(bad), &r); err == nil {
			t.Errorf("%s was read", bad)
		}
	}

	// What a rule for BitTorrent makes the server do.
	pool := []Outbound{{Tag: "pool", Type: OutboundSOCKS5, Servers: []string{"127.0.0.1:1"}}}
	for name, c := range map[string]struct {
		rules        []RoutingRule
		looks, waits bool
	}{
		"none":                      {nil, false, false},
		"blocked":                   {[]RoutingRule{block}, true, false},
		"blocked, and QUIC":         {[]RoutingRule{block, quic}, true, true},
		"blocked by a rule of both": {[]RoutingRule{{Protocol: []string{"bittorrent", "quic"}, Outbound: OutboundBlock}}, true, true},
		"sent through a proxy":      {[]RoutingRule{aboutTorrents("pool")}, false, true},
		"some of it blocked":        {[]RoutingRule{some, aboutTorrents("pool")}, true, true},
	} {
		r := &Routing{Rules: c.rules, Outbounds: pool}
		rt, err := newRoutes(r, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.blocksTorrents() != c.looks || rt.Protocols() != c.waits {
			t.Errorf("%s: looked for %v, waited for %v; want %v and %v", name, r.blocksTorrents(), rt.Protocols(), c.looks, c.waits)
		}
	}
}

// BitTorrent goes nowhere from a server with nothing said in its file, over TCP and over
// UDP, by a rule that is in its routing as any other: it can be taken away, or be for a part
// alone, and the rules before it go before it. What is something else goes through.
func TestTorrentsAreBlockedByARule(t *testing.T) {
	ts := startServer(t, nil)
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	streams, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	datagrams, ok := ch.PacketDialer()
	if !ok {
		t.Fatal("the chain carries no datagrams")
	}
	const (
		peer = "\x13BitTorrent protocol\x00\x00\x00\x00\x00\x10\x00\x05"
		dht  = "d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
	)
	// echoes answers at a port of its own each time, since an address BitTorrent was spoken
	// to is not reached again.
	echoed := func(network, said string) bool {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		buf := make([]byte, 256)
		if network == "tcp" {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				if c, err := ln.Accept(); err == nil {
					io.Copy(c, c)
					c.Close()
				}
			}()
			dst, _ := transport.ParseAddress(ln.Addr().String())
			c, err := streams.DialStream(ctx, dst)
			if err != nil {
				t.Fatalf("%q: %v", said, err)
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			c.Write([]byte(said))
			n, _ := io.ReadFull(c, buf[:len(said)])
			return string(buf[:n]) == said
		}
		echo, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer echo.Close()
		go func() {
			b := make([]byte, 2048)
			for {
				n, from, err := echo.ReadFrom(b)
				if err != nil {
					return
				}
				echo.WriteTo(b[:n], from)
			}
		}()
		dst, _ := transport.ParseAddress(echo.LocalAddr().String())
		c, err := datagrams.DialPacket(ctx, dst)
		if err != nil {
			t.Fatalf("%q: %v", said, err)
		}
		defer c.Close()
		for range 3 {
			c.WriteTo([]byte(said), nil)
			c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			if n, _, err := c.ReadFrom(buf); err == nil {
				return string(buf[:n]) == said
			}
		}
		return false
	}
	check := func(when string, torrents bool) {
		t.Helper()
		for _, c := range []struct {
			network, said string
			want          bool
		}{{"tcp", peer, torrents}, {"udp", dht, torrents}, {"tcp", "SSH-2.0-OpenSSH_9.6\r\n", true}, {"udp", "a game's own", true}} {
			if got := echoed(c.network, c.said); got != c.want {
				t.Errorf("%s: %q over %s went through: %v, want %v", when, c.said[:8], c.network, got, c.want)
			}
		}
	}
	say := func() (r Routing) {
		t.Helper()
		if _, err := ts.call("GET", "/api/routing", nil, &r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	put := func(rules ...RoutingRule) {
		t.Helper()
		if _, err := ts.call("PUT", "/api/routing", Routing{Rules: rules}, nil); err != nil {
			t.Fatal(err)
		}
		if got := say().Rules; !reflect.DeepEqual(got, rules) {
			t.Errorf("the API says %+v, want %+v", got, rules)
		}
	}
	block := aboutTorrents(OutboundBlock)

	check("with nothing said", false)
	if r := say(); !reflect.DeepEqual(r, *NewRouting()) || !reflect.DeepEqual(r.Rules, []RoutingRule{block}) {
		t.Errorf("the API says %+v", r)
	}
	if f, err := ReadFile(ts.path); err != nil || f.Routing == nil || !reflect.DeepEqual(f.Routing.Rules, []RoutingRule{block}) {
		t.Errorf("the file: %+v, %v", f.Routing, err)
	}
	put()
	check("the rule taken away", true)
	put(RoutingRule{Port: []string{"25"}, Outbound: OutboundBlock}, block)
	check("the rule after another", false)
	put(RoutingRule{IP: []string{"127.0.0.0/8"}, Outbound: OutboundDirect}, block)
	check("after one that the destination fits", true)
	put(RoutingRule{Protocol: []string{"bittorrent"}, IP: []string{"203.0.113.0/24"}, Outbound: OutboundBlock})
	check("the rule for other addresses alone", true)
	put(RoutingRule{Protocol: []string{"tls"}, Outbound: OutboundBlock}, block)
	check("with a rule for another protocol", false)
	put(aboutTorrents(OutboundDirect))
	check("a rule that lets it through", true)

	// Taken away, it stays so when the server is started again.
	put()
	ts.stop()
	ts = runServer(t, ts.path)
	if r := say(); len(r.Rules) != 0 {
		t.Errorf("started again: %+v", r)
	}
}

// A server that is brought to this version is given the rule once, first in its routing,
// and all else in it stays; but for one whose operator had allowed torrents, and one that
// passes on what it cannot read.
func TestAServerThatHadNoRuleForTorrents(t *testing.T) {
	block, ads := aboutTorrents(OutboundBlock), RoutingRule{Domain: []string{"full:ads.example.test"}, Outbound: OutboundBlock}
	pool := []Outbound{{Tag: "pool", Type: OutboundSOCKS5, Servers: []string{"127.0.0.1:1"}}}
	toPool := RoutingRule{DomainSuffix: []string{"example.test"}, Outbound: "pool"}
	// as is what an older server had in its file.
	as := func(t *testing.T, routing string, edit func(f map[string]any)) string {
		t.Helper()
		ts := startServer(t, nil)
		ts.stop()
		if err := os.Remove(filepath.Join(filepath.Dir(ts.path), "state.json")); err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(ts.path)
		var f map[string]any
		if err := json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		delete(f, "routing")
		if routing != "" {
			f["routing"] = json.RawMessage(routing)
		}
		if edit != nil {
			edit(f)
		}
		data, _ = json.Marshal(f)
		if err := os.WriteFile(ts.path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return ts.path
	}
	for name, c := range map[string]struct {
		routing string
		want    *Routing
	}{
		"no routing":            {"", &Routing{Rules: []RoutingRule{block}}},
		"rules of its own":      {`{"rules":[{"domain":["full:ads.example.test"],"outbound":"block"},{"domain_suffix":["example.test"],"outbound":"pool"}],"outbounds":[{"tag":"pool","type":"socks5","servers":["127.0.0.1:1"]}],"domain_strategy":"as_is"}`, &Routing{Rules: []RoutingRule{block, ads, toPool}, Outbounds: pool, DomainStrategy: "as_is"}},
		"a rule for it already": {`{"rules":[{"protocol":["bittorrent"],"outbound":"direct"}]}`, &Routing{Rules: []RoutingRule{aboutTorrents(OutboundDirect)}}},
		"blocked, said apart":   {`{"torrents":"block"}`, &Routing{Rules: []RoutingRule{block}}},
		"allowed":               {`{"torrents":"allow","rules":[{"domain":["full:ads.example.test"],"outbound":"block"}]}`, &Routing{Rules: []RoutingRule{ads}}},
	} {
		t.Run(name, func(t *testing.T) {
			path := as(t, c.routing, nil)
			for range 2 { // the second start finds the file as the first left it
				ts := runServer(t, path)
				var r Routing
				if _, err := ts.call("GET", "/api/routing", nil, &r); err != nil || !reflect.DeepEqual(r, *c.want) {
					t.Errorf("%+v, %v; want %+v", r, err, *c.want)
				}
				ts.stop()
				f, err := ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				f.Routing.torrentsAllowed = false
				if !reflect.DeepEqual(f.Routing, c.want) {
					t.Errorf("the file: %+v, want %+v", f.Routing, c.want)
				}
			}
		})
	}
	t.Run("a file that cannot be written", func(t *testing.T) {
		path := as(t, "", nil)
		for _, at := range []string{filepath.Join(filepath.Dir(path), "gone", "config.json"), path} {
			ts := runServerWith(t, path, nil, func(s *Server) { s.path = at })
			if r := ts.Routing(); !reflect.DeepEqual(r.Rules, []RoutingRule{block}) {
				t.Errorf("%s: %+v", at, r)
			}
			ts.stop()
		}
		if f, err := ReadFile(path); err != nil || f.Routing == nil {
			t.Errorf("once it can be: %v, %+v", err, f)
		}
	})
	t.Run("a pipe", func(t *testing.T) {
		ts := runServer(t, as(t, "", func(f map[string]any) {
			f["exit"] = map[string]any{"mode": ModePipe, "upstream": "127.0.0.1:1"}
		}))
		if r := ts.Routing(); !r.plain() {
			t.Errorf("%+v", r)
		}
	})
}

// The public trackers' names come with Novra, and are read from a server's own list of
// sites where that has them.
func TestTheNamesOfTrackers(t *testing.T) {
	ts := startServer(t, nil)
	for end := time.Now().Add(10 * time.Second); ts.trackers.Load() == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the names were not read")
		}
	}
	if ts.isTracker("www.example.com") || ts.isTracker("") {
		t.Error("a site is taken for a tracker")
	}
	if !ts.isTracker("retracker.local") {
		t.Error("a public tracker is not known")
	}
	// The route tester says so, by the rule that blocks them.
	for _, c := range []struct {
		dest string
		r    *Routing
		want RouteResult
	}{
		{"https://Retracker.local/announce", nil, RouteResult{Outbound: OutboundBlock, Why: "rule 1", Rule: 1}},
		{"retracker.local", &Routing{Rules: []RoutingRule{{Domain: []string{"full:retracker.local"}, Outbound: OutboundDirect}, aboutTorrents(OutboundBlock)}}, RouteResult{Outbound: OutboundDirect, Why: "rule 1", Rule: 1}},
		{"retracker.local", &Routing{Rules: []RoutingRule{aboutTorrents(OutboundDirect)}, Default: OutboundBlock}, RouteResult{Outbound: OutboundBlock, Why: "default"}},
		{"retracker.local", &Routing{}, RouteResult{Outbound: OutboundDirect, Why: "no routing"}},
		{"www.example.com", nil, RouteResult{Outbound: OutboundDirect, Why: "default"}},
	} {
		var got RouteResult
		if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: c.dest, Routing: c.r}, &got); err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s by %+v: %+v, %v; want %+v", c.dest, c.r, got, err, c.want)
		}
	}
}
