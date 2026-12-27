// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// ownMemory keeps hints, tallies, and what the engine keeps by name.
type ownMemory struct {
	hintMemory
	fresh json.RawMessage
	kept  map[string]json.RawMessage
}

func newOwnMemory() *ownMemory {
	return &ownMemory{hintMemory: hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{}}, kept: map[string]json.RawMessage{}}
}

func (m *ownMemory) RememberFresh(raw json.RawMessage) error     { m.fresh = raw; return nil }
func (m *ownMemory) RecallFresh() json.RawMessage                { return m.fresh }
func (m *ownMemory) Keep(name string, raw json.RawMessage) error { m.kept[name] = raw; return nil }
func (m *ownMemory) Kept(name string) json.RawMessage            { return m.kept[name] }
func (m *ownMemory) engine(user ...firsts.Beginning) (e *Engine) {
	e = &Engine{cfg: Config{Memory: m}, log: slog.New(slog.DiscardHandler)}
	e.ApplyWays(config.WaysSettings{Firsts: user})
	return e
}

func written(names ...string) (list []firsts.Beginning) {
	for _, n := range names {
		list = append(list, firsts.Beginning{Name: n, Packets: []string{"<rc 9>", "<n>"}})
	}
	return list
}

// ownChains are a server's ways: over TLS, over QUIC and HTTP/3 as they are and beginning
// with what is written for the network, and over DNS.
func ownChains(t *testing.T) (chains []config.Chain) {
	return []config.Chain{
		novraChain(t, "tls", map[string]any{"server": "s.example.org:443"}),
		novraChain(t, "quic", map[string]any{"server": "s.example.org:443"}),
		novraChain(t, "quic", map[string]any{"server": "s.example.org:443", "first": "own"}),
		novraChain(t, "xhttp", map[string]any{"server": "s.example.org:8443", "path": "/x", "http3": true, "first": "own"}),
		novraChain(t, "xhttp", map[string]any{"server": "cdn.example.org:443", "host": "cdn.example.org", "path": "/x", "http3": true, "first": "own"}),
		novraChain(t, "noise-kcp", nil),
	}
}

// Ways that begin with what is written for the network are none where nothing is: neither
// tried nor checked. What is written for a network by its owner is for that one alone, as
// soon as the server said it, and the user's own is for all.
func TestWaysOfItsOwnWaitForWhatIsWritten(t *testing.T) {
	chains := ownChains(t)
	peer := chains[0].Peer()
	m := newOwnMemory()
	m.places["net-home"] = relay.Place{Country: "IR", ASN: 58224}
	e := m.engine()
	tried := func(e *Engine, network string) []int { return e.orderFresh(chains, "", network, time.Now()) }
	all, without := []int{0, 1, 2, 3, 4, 5}, []int{0, 1, 5}
	if got := tried(e, "mobile 432-11"); !slices.Equal(got, without) {
		t.Errorf("with nothing written: %v", got)
	}
	if not := e.notUsed("mobile 432-11", chains); !not[2] || !not[3] || !not[4] || not[0] || not[1] || not[5] {
		t.Errorf("not checked: %v", not)
	}
	if chains[1].BeginsWithOwn() || e.firstsOf(chains[1]) != nil {
		t.Error("a way that begins as it is is given something to begin with")
	}

	m.hints[peer] = relay.Hints{You: relay.Place{Country: "IR"}, Firsts: &firsts.Given{By: map[string][]firsts.Beginning{"432-11": written("a", "b"), "AS58224": written("home")}}}
	for network, c := range map[string]struct {
		want  []int
		names []string
	}{
		"mobile 432-11": {all, []string{"a", "b"}}, "mobile 432-35": {without, nil}, "net-home": {all, []string{"home"}}, "net-new": {without, nil},
	} {
		if got := tried(e, network); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", network, got, c.want)
		}
		var names []string
		for _, b := range e.firstsOn(network, peer) {
			names = append(names, b.Name)
		}
		if !slices.Equal(names, c.names) {
			t.Errorf("%s: %q is written, want %q", network, names, c.names)
		}
	}
	e = m.engine(written("mine")...)
	for _, network := range []string{"mobile 432-11", "mobile 432-35", "net-new"} {
		if list := e.firstsOn(network, peer); len(list) != 1 || list[0].Name != "mine" || !slices.Equal(tried(e, network), all) {
			t.Errorf("%s, with the user's own: %+v", network, list)
		}
	}
}

// Of what is written for a network, that behind which a connection was made goes first the
// next time, also once the application was started again, for ways that go the same road;
// and that which was answered with none made goes last.
func TestWhatGotThroughGoesFirst(t *testing.T) {
	chains := ownChains(t)
	peer := chains[0].Peer()
	m := newOwnMemory()
	m.hints[peer] = relay.Hints{Firsts: &firsts.Given{All: written("a", "b", "c", "d")}}
	network := "mobile 432-11"
	begin := func(e *Engine, c config.Chain) (f transport.Firsts, names []string) {
		e.cfg.Network, e.onNetwork.at = func() string { return network }, time.Time{}
		f = e.learns(transport.Env{}, c).Firsts()
		for _, r := range f.List {
			names = append(names, r.Name)
		}
		return f, names
	}
	e := m.engine()
	f, names := begin(e, chains[2])
	if !slices.Equal(names, []string{"a", "b", "c", "d"}) {
		t.Fatalf("at first: %q", names)
	}
	f.Tell("a", transport.FirstSilent)
	f.Tell("b", transport.FirstAnswered)
	f.Tell("c", transport.FirstMade)
	f.Tell("nobody", transport.FirstMade)
	for range 2 { // and by an engine that was started anew
		if _, names := begin(e, chains[2]); !slices.Equal(names, []string{"c", "a", "d", "b"}) {
			t.Errorf("the next time: %q", names)
		}
		for _, other := range chains[3:5] {
			if _, names := begin(e, other); !slices.Equal(names, []string{"a", "b", "c", "d"}) {
				t.Errorf("another road: %q", names)
			}
		}
		e = m.engine()
	}
	network = "mobile 432-35"
	if _, names := begin(e, chains[2]); !slices.Equal(names, []string{"a", "b", "c", "d"}) {
		t.Errorf("another network: %q", names)
	}
	network = "mobile 432-11"
	// One of the same name with other packets is another.
	list := written("a", "b", "c", "d")
	list[2].Packets = []string{"<b 00>"}
	m.hints[peer] = relay.Hints{Firsts: &firsts.Given{All: list}}
	if _, names := begin(e, chains[2]); !slices.Equal(names, []string{"a", "c", "d", "b"}) {
		t.Errorf("with other packets: %q", names)
	}

	// The server is told of each, and which list it was; a way to a CDN, which tries
	// several addresses at once, of each once.
	c := chains[4]
	f, _ = begin(e, c)
	for _, name := range []string{"a", "a", "b", "c", "a", "c"} {
		f.Tell(name, transport.FirstSilent)
	}
	f.Tell("b", transport.FirstAnswered)
	s := &session{}
	e.keepTry(s, network, c, attempt{err: context.DeadlineExceeded})
	f.Tell("a", transport.FirstSilent)
	f.Tell("d", transport.FirstMade)
	e.madeWay(s, network, c, attempt{took: time.Second, shown: "d"})
	tries := e.untold.withMade()
	if len(tries) != 2 {
		t.Fatalf("%d tries are told of", len(tries))
	}
	want := []relay.Try{
		{Way: "xhttp", Form: "h3-own", Port: 443, Why: "timeout", Names: []relay.NameTry{{Name: "a", Fate: "silent"}, {Name: "b", Fate: "answered"}, {Name: "c", Fate: "silent"}}, Texts: firsts.Digest(list)},
		{Way: "xhttp", Form: "h3-own", Port: 443, OK: true, MS: 1000, Names: []relay.NameTry{{Name: "a", Fate: "silent"}, {Name: "d", Fate: "answered"}}, Texts: firsts.Digest(list)},
	}
	for i, u := range tries {
		if u.Try.Phases = nil; !reflect.DeepEqual(u.Try, want[i]) {
			t.Errorf("told %+v, want %+v", u.Try, want[i])
		}
	}
}

// What a way did with other packets does not hold it back once the owner wrote new ones:
// neither what the engine saw, nor what was kept between runs, nor where it rested. What was
// written for another network leaves it as it is.
func TestOtherPacketsAreAnotherMatter(t *testing.T) {
	chains := ownChains(t)
	peer, network, now := chains[0].Peer(), "mobile 432-11", time.Now()
	own := chains[2]
	m := newOwnMemory()
	give := func(by map[string][]firsts.Beginning) { m.hints[peer] = relay.Hints{Firsts: &firsts.Given{By: by}} }
	give(map[string][]firsts.Beginning{"432-11": written("a")})
	e := m.engine()
	place := func() int { return slices.Index(e.orderFresh(chains, "", network, now), 2) }
	if place() != 2 {
		t.Fatalf("at first it is in place %d", place())
	}
	for range 4 {
		e.note(network, own, failedOnce, now)
		e.steady.news(network, own, transport.WayNews{Lost: true, Counted: true, Lived: time.Second}, now)
	}
	if place() != 5 || !e.steady.tried(network, own) || !e.steady.shaky(network, own, now) {
		t.Fatalf("after it failed: place %d, tried %v", place(), e.steady.tried(network, own))
	}
	give(map[string][]firsts.Beginning{"432-11": written("a"), "IR": written("b")})
	if place() != 5 {
		t.Errorf("after another network's changed: place %d", place())
	}
	e.keepFresh()
	give(map[string][]firsts.Beginning{"432-11": written("c")})
	if place() != 2 || e.steady.tried(network, own) || e.steady.shaky(network, own, now) {
		t.Errorf("after its own changed: place %d, tried %v", place(), e.steady.tried(network, own))
	}
	e = m.engine() // which reads what was kept with the packets before
	if place() != 2 {
		t.Errorf("started again: place %d", place())
	}
	give(map[string][]firsts.Beginning{"432-11": written("a")})
	if place() != 5 {
		t.Errorf("with those from before, which failed: place %d", place())
	}
	e.note(network, own, connectedOnce, now)
	give(map[string][]firsts.Beginning{"432-11": written("c")})
	e.note(network, own, connectedOnce, now)
	if got := e.tally(network, own, now); got.OK != 1 || got.Failed != 0 {
		t.Errorf("a way that connected with new packets: %+v", got)
	}
}

// What the ports of such ways let through is learned apart from the others', which begin
// as calls do once one was stopped.
func TestPortsOfItsOwnAreLearnedApart(t *testing.T) {
	chains := ownChains(t)
	e := newOwnMemory().engine(written("mine")...)
	e.cfg.Network = func() string { return "mobile 432-11" }
	quic, own := e.learns(transport.Env{}, chains[1]), e.learns(transport.Env{}, chains[2])
	straight, cdn := e.learns(transport.Env{}, chains[3]), e.learns(transport.Env{}, chains[4])
	seen := []any{quic.PortLimits(), own.PortLimits(), straight.H3Limits(), cdn.H3Limits()}
	for i, l := range seen {
		if slices.Contains(seen[:i], l) {
			t.Errorf("%d is learned with another", i)
		}
	}
	if quic.Firsts != nil || own.Firsts == nil || straight.Firsts == nil || cdn.Firsts == nil {
		t.Error("not those ways that begin with what is written are given it")
	}
	if k := kindOf(chains[2]); k != "quic·own" || kindOf(chains[3]) != "xhttp·h3-own" || familyOf(chains[3]) != "quic" || familyOf(chains[2]) != "quic" {
		t.Errorf("the kinds: %s, %s of %s", k, kindOf(chains[3]), familyOf(chains[3]))
	}
}
