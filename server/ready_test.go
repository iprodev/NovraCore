// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// local is a rule for what is not on the internet.
func local(outbound string) RoutingRule {
	return RoutingRule{List: []string{"private"}, Outbound: outbound}
}

// The rule that blocks what is not on the internet is put after the one about BitTorrent,
// and only where there is none about it. One that sends some of it on stays before it.
func TestTheRuleForLocal(t *testing.T) {
	torrents, block := forTorrents(OutboundBlock), local(OutboundBlock)
	ads := RoutingRule{Domain: []string{"geosite:category-ads-all"}, Outbound: OutboundBlock}
	office := RoutingRule{DomainSuffix: []string{"office.local"}, Outbound: "office"}
	loop := RoutingRule{IP: []string{"127.0.0.0/8"}, Outbound: OutboundBlock}
	xray := RoutingRule{IP: []string{"geoip:private"}, Outbound: OutboundBlock}
	for name, c := range map[string]struct{ rules, want []RoutingRule }{
		"no rule":                       {nil, []RoutingRule{block}},
		"the one for torrents":          {[]RoutingRule{torrents}, []RoutingRule{torrents, block}},
		"others after it":               {[]RoutingRule{torrents, ads}, []RoutingRule{torrents, block, ads}},
		"others before it":              {[]RoutingRule{ads, torrents}, []RoutingRule{block, ads, torrents}},
		"one already":                   {[]RoutingRule{ads, block}, []RoutingRule{ads, block}},
		"one already, as Xray's":        {[]RoutingRule{ads, xray}, []RoutingRule{ads, xray}},
		"one that sends all of it on":   {[]RoutingRule{local("office")}, []RoutingRule{local("office")}},
		"one that sends some of it on":  {[]RoutingRule{torrents, ads, office, ads}, []RoutingRule{torrents, ads, office, block, ads}},
		"one that blocks some, further": {[]RoutingRule{torrents, ads, loop}, []RoutingRule{torrents, block, ads, loop}},
	} {
		r := Routing{Rules: slices.Clone(c.rules)}
		if put := r.blockLocal(); !reflect.DeepEqual(r.Rules, c.want) || put != (len(c.want) > len(c.rules)) {
			t.Errorf("%s: %+v (put: %v), want %+v", name, r.Rules, put, c.want)
		}
	}

	for name, c := range map[string]struct {
		exit Exit
		want *Routing
	}{
		"a server":                        {Exit{}, &Routing{Rules: []RoutingRule{torrents, block}}},
		"one that lets into its networks": {Exit{AllowPrivate: true}, &Routing{Rules: []RoutingRule{torrents}}},
		"one that passes all on":          {Exit{Mode: ModePipe, Upstream: "127.0.0.1:1"}, nil},
	} {
		if r := NewRouting(c.exit); !reflect.DeepEqual(r, c.want) {
			t.Errorf("%s: %+v, want %+v", name, r, c.want)
		}
	}

	// It asks for no more than there was: what is at an address is reached without waiting
	// for the name it is wanted by.
	rt, err := newRoutes(NewRouting(Exit{}), t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Names() || rt.Protocols() || rt.Attrs(80) {
		t.Errorf("names %v, protocols %v, attrs %v", rt.Names(), rt.Protocols(), rt.Attrs(80))
	}
}

// deadEnd is a proxy that notes the destinations it is asked for, and reaches none.
type deadEnd struct {
	mu  sync.Mutex
	dst []string
}

func (a *deadEnd) DialStream(_ context.Context, dst transport.Address) (net.Conn, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dst = append(a.dst, dst.String())
	return nil, &transport.DialError{Code: transport.DialHostUnreachable}
}

// take returns what it was asked for since the last time.
func (a *deadEnd) take() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	dst := a.dst
	a.dst = nil
	return dst
}

// Neither the machine a server is on nor the networks around it are reached through it, by
// an address or by a name that is known there alone, whatever sends the rest through a proxy;
// and the test of the rules says which one decides.
func TestLocalIsBlockedByARule(t *testing.T) {
	proxy := &deadEnd{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { (&socks5.Server{Dialer: proxy}).Serve(ctx, ln); close(served) }()
	defer func() { cancel(); <-served }()

	pool := Outbound{Tag: "pool", Type: OutboundSOCKS5, Servers: []string{ln.Addr().String()}}
	ts := startServer(t, func(f *File) {
		f.Exit = Exit{}
		f.Routing = &Routing{Outbounds: []Outbound{pool}, Default: "pool"}
	})
	routing := ts.Routing()
	if want := []RoutingRule{forTorrents(OutboundBlock), local(OutboundBlock)}; !reflect.DeepEqual(routing.Rules, want) {
		t.Fatalf("the rules: %+v, want %+v", routing.Rules, want)
	}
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
	reach := func(to string) error {
		t.Helper()
		dst, err := transport.ParseAddress(to)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		c, err := streams.DialStream(ctx, dst)
		if err == nil {
			c.Close()
		}
		return err
	}
	names := []string{"localhost:80", "printer.local:631", "nas.home.arpa:443"}
	addresses := []string{"127.0.0.1:22", "10.1.2.3:80", "192.168.1.1:80", "169.254.169.254:80", "[::1]:80", "[fd00::1]:80"}
	for _, to := range slices.Concat(names, addresses) {
		if err := reach(to); transport.CodeOf(err) != transport.DialNotAllowed {
			t.Errorf("%s: %v", to, err)
		}
		if got := proxy.take(); got != nil {
			t.Errorf("%s: the proxy was asked for %v", to, got)
		}
		var said RouteResult
		if _, err := ts.call("POST", "/api/routing/test", RouteTest{Destination: to}, &said); err != nil || said.Outbound != OutboundBlock || said.Rule != 2 {
			t.Errorf("%s: the rules say %+v, %v", to, said, err)
		}
	}
	if err := reach("example.test:80"); transport.CodeOf(err) != transport.DialHostUnreachable || !slices.Equal(proxy.take(), []string{"example.test:80"}) {
		t.Errorf("another site: %v", err)
	}

	// Without the rule a proxy is asked for the names, as for any other. The addresses are
	// refused all the same.
	routing.Rules = routing.Rules[:1]
	if _, err := ts.call("PUT", "/api/routing", routing, nil); err != nil {
		t.Fatal(err)
	}
	for _, to := range names {
		if err := reach(to); transport.CodeOf(err) != transport.DialHostUnreachable || !slices.Equal(proxy.take(), []string{to}) {
			t.Errorf("%s, with no rule: %v", to, err)
		}
	}
	for _, to := range addresses {
		if err := reach(to); transport.CodeOf(err) != transport.DialNotAllowed || proxy.take() != nil {
			t.Errorf("%s, with no rule: %v", to, err)
		}
	}
}

// A server that is brought to this version is given the rule once, and all else in its
// routing stays. One that lets into its own networks is not, as long as it does; nor is one
// that passes on what it cannot read.
func TestAServerThatHadNoRuleForLocal(t *testing.T) {
	torrents, block := forTorrents(OutboundBlock), local(OutboundBlock)
	// as is a server with a file and a state of an older version.
	as := func(t *testing.T, exit Exit, routing *Routing, state string) string {
		t.Helper()
		ts := startServer(t, func(f *File) { f.Exit, f.Routing = exit, routing })
		ts.stop()
		f, err := ReadFile(ts.path)
		if err != nil {
			t.Fatal(err)
		}
		f.Routing = routing
		if err := errors.Join(f.WriteFile(ts.path), os.WriteFile(filepath.Join(filepath.Dir(ts.path), "state.json"), []byte(state), 0o600)); err != nil {
			t.Fatal(err)
		}
		return ts.path
	}
	rules := func(t *testing.T, path, when string, want ...RoutingRule) {
		t.Helper()
		ts := runServer(t, path)
		defer ts.stop()
		if got := ts.Routing().Rules; !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", when, got, want)
		}
		f, err := ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var written []RoutingRule
		if f.Routing != nil {
			written = f.Routing.Rules
		}
		if !reflect.DeepEqual(written, want) {
			t.Errorf("%s: the file has %+v, want %+v", when, written, want)
		}
	}
	put := func(t *testing.T, path string, edit func(f *File)) {
		t.Helper()
		f, err := ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		edit(f)
		if err := f.WriteFile(path); err != nil {
			t.Fatal(err)
		}
	}
	const v70 = `{"torrents_rule": true}`
	mail := RoutingRule{Port: []string{"25"}, Outbound: OutboundBlock}

	t.Run("with the rule for torrents", func(t *testing.T) {
		path := as(t, Exit{}, &Routing{Rules: []RoutingRule{torrents, mail}}, v70)
		rules(t, path, "first", torrents, block, mail)
		rules(t, path, "again", torrents, block, mail)
		put(t, path, func(f *File) { f.Routing.Rules = []RoutingRule{torrents, mail} })
		rules(t, path, "taken away", torrents, mail)
	})
	t.Run("with no rule for torrents any more", func(t *testing.T) {
		rules(t, as(t, Exit{}, nil, v70), "first", block)
	})
	t.Run("from before either", func(t *testing.T) {
		rules(t, as(t, Exit{}, &Routing{Rules: []RoutingRule{mail}}, `{}`), "first", torrents, block, mail)
	})
	t.Run("let into its networks", func(t *testing.T) {
		path := as(t, Exit{AllowPrivate: true}, &Routing{Rules: []RoutingRule{torrents}}, v70)
		rules(t, path, "first", torrents)
		put(t, path, func(f *File) { f.Exit.AllowPrivate = false })
		rules(t, path, "not let any more", torrents, block)
		data, err := os.ReadFile(filepath.Join(filepath.Dir(path), "state.json"))
		var st struct {
			Torrents bool `json:"torrents_rule"`
			Local    bool `json:"local_rule"`
		}
		if err := errors.Join(err, json.Unmarshal(data, &st)); err != nil || !st.Torrents || !st.Local {
			t.Errorf("the state: %s, %v", data, err)
		}
	})
	t.Run("a pipe", func(t *testing.T) {
		ts := runServer(t, as(t, Exit{Mode: ModePipe, Upstream: "127.0.0.1:1"}, nil, `{}`))
		if r := ts.Routing(); !r.Plain() {
			t.Errorf("%+v", r)
		}
	})
}
