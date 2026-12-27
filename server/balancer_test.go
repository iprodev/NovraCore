// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// poolOf are SOCKS5 outbounds with these tags; one whose tag begins with "http" is an HTTP
// proxy.
func poolOf(tags ...string) (out []Outbound) {
	for _, tag := range tags {
		o := Outbound{Tag: tag, Type: OutboundSOCKS5, Servers: []string{"127.0.0.1:1"}}
		if strings.HasPrefix(tag, "http") {
			o.Type = OutboundHTTP
		}
		out = append(out, o)
	}
	return out
}

func TestBalancersAreChecked(t *testing.T) {
	watched := &Observatory{SubjectSelector: []string{"w"}}
	for name, c := range map[string]struct {
		b   Balancer
		o   *Observatory
		bad string
	}{
		"fine":                      {Balancer{Tag: "b", Selector: []string{"w"}}, nil, ""},
		"with a fallback":           {Balancer{Tag: "b", Selector: []string{"w1", "direct"}, FallbackTag: "block"}, nil, ""},
		"the server itself alone":   {Balancer{Tag: "b", Selector: []string{"dir"}}, nil, ""},
		"by what is seen":           {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastPing}}, watched, ""},
		"with settings":             {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastLoad, Settings: &LeastLoad{Expected: 2, MaxRTT: "1s", Tolerance: 0.5, Baselines: []string{"10ms"}, Costs: []Cost{{Match: "w1"}}}}}, watched, ""},
		"no tag":                    {Balancer{Selector: []string{"w"}}, nil, "tag"},
		"an outbound's tag":         {Balancer{Tag: "w1", Selector: []string{"w"}}, nil, "taken"},
		"block's tag":               {Balancer{Tag: "block", Selector: []string{"w"}}, nil, "taken"},
		"nothing to choose from":    {Balancer{Tag: "b"}, nil, "selector"},
		"an empty selector":         {Balancer{Tag: "b", Selector: []string{""}}, nil, "selector"},
		"outbounds that are not":    {Balancer{Tag: "b", Selector: []string{"x", "block"}}, nil, "no outbound's tag begins with x, block"},
		"a fallback that is not":    {Balancer{Tag: "b", Selector: []string{"w"}, FallbackTag: "b"}, nil, "fallback_tag"},
		"a strategy that is not":    {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: "best"}}, nil, "strategy"},
		"nobody looks":              {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastPing}}, nil, "an observatory"},
		"looks elsewhere":           {Balancer{Tag: "b", Selector: []string{"x1", "y"}, Strategy: Strategy{Type: StrategyLeastLoad}}, watched, "an observatory"},
		"settings of another":       {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Settings: &LeastLoad{Expected: 1}}}, nil, "only least_load"},
		"a bad time":                {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastLoad, Settings: &LeastLoad{MaxRTT: "soon"}}}, watched, "max_rtt"},
		"a bad baseline":            {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastLoad, Settings: &LeastLoad{Baselines: []string{"0s"}}}}, watched, "baselines"},
		"a tolerance above all":     {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastLoad, Settings: &LeastLoad{Tolerance: 2}}}, watched, "tolerance"},
		"a cost for a bad pattern":  {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastLoad, Settings: &LeastLoad{Costs: []Cost{{Regexp: true, Match: "("}}}}}, watched, "costs"},
		"a cost for nothing at all": {Balancer{Tag: "b", Selector: []string{"w"}, Strategy: Strategy{Type: StrategyLeastLoad, Settings: &LeastLoad{Costs: []Cost{{Value: 2}}}}}, watched, "costs"},
	} {
		r := Routing{Outbounds: poolOf("w1", "w2", "y"), Balancers: []Balancer{c.b}, Observatory: c.o,
			Rules: []RoutingRule{{Network: "tcp,udp", Outbound: "b"}}, Default: "b"}
		if c.b.Tag != "b" {
			r.Rules, r.Default = nil, ""
		}
		err := r.Validate()
		if (c.bad == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.bad) {
			t.Errorf("%s: %v", name, err)
		}
	}
	r := Routing{Outbounds: poolOf("w1"), Balancers: []Balancer{{Tag: "b", Selector: []string{"w"}}, {Tag: "b", Selector: []string{"w"}}}}
	if err := r.Validate(); err == nil || !strings.Contains(err.Error(), "balancers[1]") {
		// The tag of one is not another's.
		t.Errorf("the same tag twice: %v", err)
	}
}

func sightOf(ms int) *sight {
	d := time.Duration(ms) * time.Millisecond
	return &sight{alive: true, delay: d, deviation: d, all: 1}
}

// Which outbounds a balancer takes, by what is known of them, as Xray's do.
func TestWhatABalancerTakes(t *testing.T) {
	dead := &sight{all: 1, fail: 1}
	five := map[string]*sight{"a": sightOf(10), "b": sightOf(20), "c": sightOf(30), "d": sightOf(40), "e": sightOf(50)}
	load := func(l LeastLoad) Strategy { return Strategy{Type: StrategyLeastLoad, Settings: &l} }
	ms := func(list ...int) (out []string) {
		for _, n := range list {
			out = append(out, fmt.Sprintf("%dms", n))
		}
		return out
	}
	for name, c := range map[string]struct {
		s       Strategy
		tags    string
		network string
		seen    map[string]*sight
		rests   string // of UDP too: "x/udp" refuses to carry it
		want    string
	}{
		"any, and nothing seen":                {Strategy{}, "a b c", "tcp", nil, "", "a b c"},
		"any but the dead":                     {Strategy{}, "a b c", "tcp", map[string]*sight{"b": dead, "c": sightOf(5)}, "", "a c"},
		"any but one that did not answer":      {Strategy{Type: StrategyRoundRobin}, "a b c", "tcp", nil, "b", "a c"},
		"none is left":                         {Strategy{}, "a b", "tcp", map[string]*sight{"a": dead}, "b", ""},
		"UDP over what carries it":             {Strategy{}, "a http1 b", "udp", nil, "", "a b"},
		"UDP, and nothing carries it":          {Strategy{}, "http1 http2", "udp", nil, "", ""},
		"UDP, and one refused it":              {Strategy{}, "a b c", "udp", nil, "b/udp", "a c"},
		"TCP, of one that refused UDP":         {Strategy{}, "a b c", "tcp", nil, "b/udp", "a b c"},
		"the soonest that carries UDP":         {Strategy{Type: StrategyLeastPing}, "a b c", "udp", map[string]*sight{"b": sightOf(20), "c": sightOf(10)}, "c/udp", "b"},
		"the soonest":                          {Strategy{Type: StrategyLeastPing}, "a b c d e", "tcp", map[string]*sight{"b": sightOf(20), "c": sightOf(10), "d": dead}, "", "c"},
		"the soonest that answers now":         {Strategy{Type: StrategyLeastPing}, "a b c", "tcp", map[string]*sight{"b": sightOf(20), "c": sightOf(10)}, "c", "b"},
		"the soonest, though it did not":       {Strategy{Type: StrategyLeastPing}, "a b c", "tcp", map[string]*sight{"c": sightOf(10)}, "c", "c"},
		"nothing seen yet":                     {Strategy{Type: StrategyLeastPing}, "a b c", "tcp", nil, "b", "a c"},
		"all seen dead":                        {Strategy{Type: StrategyLeastPing}, "a b", "tcp", map[string]*sight{"a": dead, "b": dead}, "", ""},
		"those seen are dead":                  {Strategy{Type: StrategyLeastPing}, "a b", "tcp", map[string]*sight{"a": dead}, "", ""},
		"the steadiest":                        {Strategy{Type: StrategyLeastLoad}, "e d c b a", "tcp", five, "", "a"},
		"the three steadiest":                  {load(LeastLoad{Expected: 3}), "e d c b a", "tcp", five, "", "a b c"},
		"more than there are":                  {load(LeastLoad{Expected: 9, Baselines: ms(5)}), "a b c d e", "tcp", five, "", "a b c d e"},
		"under a baseline":                     {load(LeastLoad{Baselines: ms(25)}), "a b c d e", "tcp", five, "", "a b"},
		"none under the baseline":              {load(LeastLoad{Baselines: ms(5)}), "a b c d e", "tcp", five, "", ""},
		"under the second":                     {load(LeastLoad{Baselines: ms(5, 35)}), "a b c d e", "tcp", five, "", "a b c"},
		"under the first that has two":         {load(LeastLoad{Expected: 2, Baselines: ms(15, 35, 100)}), "a b c d e", "tcp", five, "", "a b c"},
		"two, though none is under it":         {load(LeastLoad{Expected: 2, Baselines: ms(5)}), "a b c d e", "tcp", five, "", "a b"},
		"not those that take long":             {load(LeastLoad{Expected: 5, MaxRTT: "30ms"}), "a b c d e", "tcp", five, "", "a b"},
		"not those that fail often":            {load(LeastLoad{Expected: 5, Tolerance: 0.1}), "a b", "tcp", map[string]*sight{"a": {alive: true, all: 10, fail: 2}, "b": {alive: true, all: 10, fail: 1}}, "", "b"},
		"a cost of its own":                    {load(LeastLoad{Expected: 2, Costs: []Cost{{Match: "a", Value: 16}}}), "a b c d e", "tcp", five, "", "b c"},
		"a cost by the number in a tag":        {load(LeastLoad{Costs: []Cost{{Regexp: true, Match: `x[0-9]+$`}}}), "v-x1 v-x100", "tcp", map[string]*sight{"v-x1": sightOf(30), "v-x100": sightOf(10)}, "", "v-x1"},
		"the first cost that fits":             {load(LeastLoad{Costs: []Cost{{Match: "a", Value: 1}, {Match: "a", Value: 100}}}), "a b", "tcp", five, "", "a"},
		"the sooner of two that are as steady": {Strategy{Type: StrategyLeastLoad}, "a b", "tcp", map[string]*sight{"a": {alive: true, all: 2, delay: 9, deviation: 5}, "b": {alive: true, all: 2, delay: 8, deviation: 5}}, "", "b"},
	} {
		r := &Routing{Outbounds: poolOf(strings.Fields(c.tags)...)}
		if c.s.Type == StrategyLeastPing || c.s.Type == StrategyLeastLoad {
			r.Observatory = &Observatory{SubjectSelector: strings.Fields(c.tags)}
		}
		b, err := newBalancer(Balancer{Tag: "it", Selector: strings.Fields(c.tags), Strategy: c.s}, r)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		of := known{
			seen:  func(tag string) *sight { return c.seen[tag] },
			rests: func(tag string) bool { return slices.Contains(strings.Fields(c.rests), tag) },
			noUDP: func(tag string) bool { return slices.Contains(strings.Fields(c.rests), tag+"/udp") },
		}
		got := b.among(c.network, of)
		if !slices.Equal(got, strings.Fields(c.want)) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
		for range 20 {
			// Without a fallback something is tried, but where all are seen to be dead.
			one := b.pick(c.network, of)
			if len(got) > 0 && !slices.Contains(got, one) || len(got) == 0 && c.s.Type != StrategyLeastPing && c.s.Type != StrategyLeastLoad && one == "" {
				t.Errorf("%s: picked %q of %q", name, one, got)
			}
		}
	}
}

// In turn is in turn, and random is not always the same.
func TestInTurnAndAtRandom(t *testing.T) {
	r := &Routing{Outbounds: poolOf("a", "b", "c")}
	no := func(string) bool { return false }
	nothing := known{seen: func(string) *sight { return nil }, rests: no, noUDP: no}
	b, err := newBalancer(Balancer{Tag: "it", Selector: []string{"a", "b", "c"}, Strategy: Strategy{Type: StrategyRoundRobin}}, r)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for range 7 {
		got = append(got, b.pick("tcp", nothing))
	}
	if strings.Join(got, "") != "abcabca" {
		t.Errorf("in turn: %q", got)
	}
	b, _ = newBalancer(Balancer{Tag: "it", Selector: []string{"a", "b", "c"}}, r)
	count := map[string]int{}
	for range 3000 {
		count[b.pick("tcp", nothing)]++
	}
	for _, tag := range []string{"a", "b", "c"} {
		if count[tag] < 850 || count[tag] > 1150 {
			t.Errorf("at random: %v", count)
			break
		}
	}
}

// Where none of a balancer's outbounds will do the fallback takes the connection, and
// without one, what takes all that no rule fits.
func TestWhereABalancerFallsBack(t *testing.T) {
	dead := map[string]*sight{"w1": {all: 1, fail: 1}, "w2": {all: 1, fail: 1}}
	for name, c := range map[string]struct {
		fallback, byDefault string
		strategy            string
		want                []string
	}{
		"the fallback":                        {"other", "", StrategyLeastPing, []string{"other"}},
		"the server itself":                   {"direct", "other", StrategyRandom, []string{"direct"}},
		"nowhere":                             {"block", "other", StrategyRandom, []string{"block"}},
		"the default":                         {"", "other", StrategyLeastPing, []string{"other"}},
		"the default, that is the server":     {"", "", StrategyLeastLoad, []string{"direct"}},
		"the default, a balancer":             {"", "second", StrategyLeastPing, []string{"other"}},
		"the default is itself":               {"", "first", StrategyLeastPing, []string{"w1", "w2"}},
		"at random, and with no fallback":     {"", "other", StrategyRandom, []string{"w1", "w2"}},
		"in turn, and with no fallback":       {"", "other", StrategyRoundRobin, []string{"w1", "w2"}},
		"the default blocks what is not said": {"", "block", StrategyLeastPing, []string{"block"}},
	} {
		r := &Routing{Outbounds: poolOf("w1", "w2", "other"), Default: c.byDefault, Observatory: &Observatory{SubjectSelector: []string{"w"}},
			Balancers: []Balancer{{Tag: "first", Selector: []string{"w"}, FallbackTag: c.fallback, Strategy: Strategy{Type: c.strategy}}, {Tag: "second", Selector: []string{"oth"}}}}
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		rt, err := newRoutes(r, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		rt.seen = func(tag string) *sight { return dead[tag] }
		for range 10 {
			if to := rt.to("first", "tcp"); !slices.Contains(c.want, to.tag) {
				t.Errorf("%s: %q, want one of %q", name, to.tag, c.want)
			}
		}
	}
}

// A connection to a proxy that does not answer goes through another at once, and not to one
// that cannot take it: the server's own network is not dialed here.
func TestAnotherProxyTakesTheConnection(t *testing.T) {
	good := newProxy(t)
	page, _ := aPage(t)
	dst, err := transport.ParseAddress(strings.TrimSuffix(strings.TrimPrefix(page, "http://"), "/generate_204"))
	if err != nil {
		t.Fatal(err)
	}
	r := &Routing{Default: "b", Outbounds: []Outbound{poolOf("w-dead")[0], good.as("w-good")},
		Balancers: []Balancer{{Tag: "b", Selector: []string{"w", "direct"}}}}
	for range 40 {
		rt, err := newRoutes(r, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for range 3 { // the dead one is chosen by the first, or by the next
			out, err := rt.Decide(t.Context(), "tcp", dst, relay.Seen{})
			if err != nil {
				t.Fatal(err)
			}
			if out == nil {
				continue // the server itself
			}
			conn, err := out.DialStream(t.Context(), dst)
			if err != nil {
				t.Fatal(err)
			}
			conn.Close()
		}
	}
	if good.asked.Load() == 0 {
		t.Error("the good one took nothing")
	}
}

// Of a proxy that says nothing at all no more is waited for than there is time to go on to
// another; where there is none, it has all the time there is.
func TestASilentProxyIsNotWaitedFor(t *testing.T) {
	dst, err := transport.ParseAddress("192.0.2.7:443")
	if err != nil {
		t.Fatal(err)
	}
	r := &Routing{Outbounds: poolOf("w1", "w2", "alone", "http"), Balancers: []Balancer{{Tag: "b", Selector: []string{"w"}}, {Tag: "one", Selector: []string{"alone"}}, {Tag: "h", Selector: []string{"http", "alone"}}}}
	for tag, want := range map[string][]time.Duration{
		"b": {connectTimeOfMany, connectTimeOfMany, connectTime}, "one": {connectTime}, "alone": {connectTime}, "http": {connectTime},
	} {
		rt, err := newRoutes(r, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		var waited []time.Duration
		for _, p := range rt.outbounds {
			p.dial = func(_ context.Context, server string, within time.Duration) (net.Conn, error) {
				waited = append(waited, within)
				return nil, errors.New("i/o timeout")
			}
		}
		if _, err := rt.to(tag, "tcp").DialStream(t.Context(), dst); err == nil {
			t.Errorf("%s: a silent proxy answered", tag)
		}
		// Of two both were asked, and then one again or none.
		if len(waited) > len(want) || !slices.Equal(waited, want[:len(waited)]) || len(waited) < min(len(want), 2) {
			t.Errorf("%s: it waited %v, want %v", tag, waited, want)
		}
	}
}

// UDP goes where a balancer's TCP goes, or nowhere: never past the proxies because they do not
// carry it.
func TestUDPDoesNotGoPastTheProxies(t *testing.T) {
	dst, err := transport.ParseAddress("192.0.2.7:443")
	if err != nil {
		t.Fatal(err)
	}
	refuses, carries := newProxy(t), newProxy(t)
	refuses.noPackets.Store(true)
	r := &Routing{Outbounds: append(poolOf("http1"), refuses.as("w1"), carries.as("w2")), Balancers: []Balancer{
		{Tag: "http", Selector: []string{"http"}, FallbackTag: "direct"},
		{Tag: "one", Selector: []string{"w1", "http"}, FallbackTag: "direct"},
		{Tag: "both", Selector: []string{"w"}, FallbackTag: "direct"},
	}}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := newRoutes(r, t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if to := rt.to("http", "udp"); to.tag != OutboundBlock {
		t.Errorf("UDP to HTTP proxies goes to %q", to.tag)
	}
	if to := rt.to("http", "tcp"); to.tag != "http1" {
		t.Errorf("TCP to HTTP proxies goes to %q", to.tag)
	}
	// That one refuses UDP is learned by asking it.
	if to := rt.to("one", "udp"); to.tag != "w1" {
		t.Errorf("UDP goes to %q before it was refused", to.tag)
	} else if _, err := to.DialPacket(t.Context(), dst); err == nil {
		t.Error("a proxy that refuses UDP carried it")
	}
	if to := rt.to("one", "udp"); to.tag != OutboundBlock {
		t.Errorf("UDP that was refused goes to %q", to.tag)
	}
	if to := rt.to("one", "tcp"); to.tag != "w1" && to.tag != "http1" {
		t.Errorf("TCP goes to %q then", to.tag)
	}
	for range 20 {
		to := rt.to("both", "udp")
		conn, err := to.DialPacket(t.Context(), dst)
		if err != nil || to.tag != "w2" {
			t.Fatalf("UDP goes to %q, %v; the other carries it", to.tag, err)
		}
		conn.Close()
	}
}

// A proxy is left alone where it is the one that does not answer, and not where what was
// wanted through it does not: phones ask for hosts that are gone all day.
func TestAProxyIsNotBlamedForADestination(t *testing.T) {
	dst, err := transport.ParseAddress("192.0.2.7:443")
	if err != nil {
		t.Fatal(err)
	}
	// says answers each connection with these, one after each thing it reads, and closes it
	// then, or, with hold, waits.
	says := func(hold bool, answers ...string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					buf := make([]byte, 512)
					for _, a := range answers {
						if _, err := c.Read(buf); err != nil {
							return
						}
						io.WriteString(c, a)
					}
					c.Read(buf)
					if hold {
						c.Read(buf)
					}
				}()
			}
		}()
		return ln.Addr().String()
	}
	const greets, refuses = "\x05\x00", "\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00"
	gone, away := context.WithCancel(t.Context())
	away()
	for name, c := range map[string]struct {
		kind, server string
		ctx          context.Context
		rests        bool
	}{
		"nothing listens":                      {OutboundSOCKS5, "127.0.0.1:1", nil, true},
		"it takes connections and is silent":   {OutboundSOCKS5, says(true), nil, true},
		"it takes connections and closes them": {OutboundSOCKS5, says(false), nil, true},
		"it wants a password":                  {OutboundSOCKS5, says(true, "\x05\xff"), nil, true},
		"it waits for the destination":         {OutboundSOCKS5, says(true, greets), nil, false},
		"it gives the destination up":          {OutboundSOCKS5, says(false, greets), nil, false},
		"it says the destination is gone":      {OutboundSOCKS5, says(false, greets, refuses), nil, false},
		"who asked is gone":                    {OutboundSOCKS5, "127.0.0.1:1", gone, false},
		"no HTTP proxy listens":                {OutboundHTTP, "127.0.0.1:1", nil, true},
		"an HTTP proxy wants a password":       {OutboundHTTP, says(false, "HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n"), nil, true},
		"an HTTP proxy waits":                  {OutboundHTTP, says(true), nil, false},
		"an HTTP proxy finds nobody":           {OutboundHTTP, says(false, "HTTP/1.1 502 No\r\nContent-Length: 0\r\n\r\n"), nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newPool(Outbound{Tag: "w", Type: c.kind, Servers: []string{c.server}}, nil)
			ctx, cancel := context.WithTimeout(cmp.Or(c.ctx, t.Context()), 600*time.Millisecond)
			defer cancel()
			began := time.Now()
			if _, err := p.dialStream(ctx, dst, 200*time.Millisecond); err == nil {
				t.Fatal("it got through")
			}
			if took := time.Since(began); c.rests && took > 500*time.Millisecond {
				t.Errorf("it was waited for %v", took)
			}
			if p.rests() != c.rests {
				t.Errorf("it is left alone: %v", p.rests())
			}
		})
	}
}
