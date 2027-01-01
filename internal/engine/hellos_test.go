// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// helloMemory keeps what an engine learned between runs, where networks are,
// and which profiles the user ordered.
type helloMemory struct {
	keptMemory
	hintMemory
	ordered bool
}

func (m *helloMemory) OwnOrder(string) bool { return m.ordered }

// cdnChains are the ways of a server through a CDN, one in each form, as it
// gives them in another order than the forms', with a way of another kind among
// them: 0 pieces, 1 whole, 2 quic, 3 an urgent byte, 4 a decoy, 5 encrypted,
// 6 tiny pieces, 7 split, 8 disorder, 9 records.
func cdnChains(t *testing.T, given map[string]any) []config.Chain {
	t.Helper()
	cdn := func(o map[string]any) config.Chain {
		o["server"], o["host"], o["path"] = "203.0.113.1:443", "cdn.example.test", "/ws"
		return novraChain(t, "cdn", o)
	}
	hello := func(as string) map[string]any {
		o := map[string]any{"as": as}
		for k, v := range given {
			o[k] = v
		}
		return o
	}
	return []config.Chain{
		cdn(map[string]any{"fragment": true}),
		cdn(map[string]any{"fragment": false}),
		novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"}),
		cdn(map[string]any{"hello": hello(config.FormOOB)}),
		cdn(map[string]any{"hello": hello(config.FormDecoy)}),
		cdn(map[string]any{"ech": map[string]string{"cdn.example.test": "AA=="}}),
		cdn(map[string]any{"fragment": map[string]any{"name_only": true}}),
		cdn(map[string]any{"hello": hello(config.FormSplit)}),
		cdn(map[string]any{"hello": hello(config.FormDisorder)}),
		cdn(map[string]any{"hello": hello(config.FormRecords)}),
	}
}

func withDecoys(t *testing.T, chains []int) []int {
	t.Helper()
	if decoy.Supported() {
		return chains
	}
	return slices.DeleteFunc(chains, func(i int) bool { return i == 4 })
}

// The ways through a CDN are tried in the order of their forms, whatever order
// their server gives them in, each in the place such a way has; those in which a
// filter is not to read the name only once a way that showed it was stopped on the
// network, and none in a form that is not used.
func TestTheFormsOfACDNInTheirOrder(t *testing.T) {
	const network = "mobile 432-11"
	chains := cdnChains(t, nil)
	m := &helloMemory{}
	e := &Engine{log: quietLog(), cfg: Config{Memory: m}}
	e.noteHellos("p", chains)
	is := func(what, network string, want ...int) {
		t.Helper()
		if got := e.orderFresh(chains, "", network, time.Now()); !slices.Equal(got, withDecoys(t, want)) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	is("on a network where nothing was stopped", network, 1, 2, 5, 0, 6)
	if not := e.notUsed(network, chains); !maps.Equal(not, map[int]bool{3: true, 4: true, 7: true, 8: true, 9: true}) {
		t.Errorf("not used there: %v", not)
	}
	if !e.helloStopped(network, chains[1], "") && !e.knownOn(network).Stops() {
		t.Fatal("the network stopped none")
	}
	is("once one was stopped", network, 1, 4, 2, 3, 7, 8, 9, 5, 0, 6)
	is("on another network", "wifi elsewhere", 1, 2, 5, 0, 6)

	// The one that connected last goes first, whatever its form.
	if got := e.orderFresh(chains, chains[3].Digest(), network, time.Now()); got[0] != 3 {
		t.Errorf("the one that connected last does not go first: %v", got)
	}
	if got := e.orderAll(chains, chains[3].Digest(), "wifi elsewhere", time.Now()); got[0] != 3 {
		t.Errorf("the one that connected last there does not go first: %v", got)
	}

	// The user's order of the ways stands, and their own of the forms before it.
	m.ordered = true
	e.noteHellos("p", chains)
	is("in the user's order of the ways", network, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	e.ApplyCDN(config.CDNSettings{Forms: []string{hellos.Urgent, hellos.Whole}})
	is("in the user's order of the forms", network, 3, 2, 1)
	e.ApplyCDN(config.CDNSettings{Forms: []string{hellos.Tiny}})
	is("one form alone", network, 2, 6)
	only := []config.Chain{chains[1]}
	if got := e.orderFresh(only, "", network, time.Now()); !slices.Equal(got, []int{0}) {
		t.Errorf("no way is left where none is in a form that is used: %v", got)
	}

	// Where decoys arrive however few routers they are to go through none goes,
	// unless how far they go was set.
	far := netip.MustParseAddr("203.0.113.9")
	arrive := decoy.NewKnown(decoy.Kept{Stopped: time.Now(), Roads: map[string]decoy.Road{"203.0.113.0/24": {Far: 12, At: time.Now(), Less: 8}}}, nil, nil)
	arrive.Arrived(far, time.Now())
	if !arrive.Rests() {
		t.Fatal("decoys that arrive go on")
	}
	e.hellos.nets["wifi with a proxy"] = arrive
	behind := func() bool { return slices.Contains(e.orderFresh(chains, "", "wifi with a proxy", time.Now()), 4) }
	m.ordered = false
	e.noteHellos("p", chains)
	e.ApplyCDN(config.CDNSettings{})
	if behind() {
		t.Error("a decoy where none gets through")
	}
	e.ApplyCDN(config.CDNSettings{TTL: 6})
	if !behind() && decoy.Supported() {
		t.Error("no decoy where the user said how far it goes")
	}

	// What was learned is there in the next run.
	e.keepHellos()
	again := &Engine{log: quietLog(), cfg: Config{Memory: m}}
	if !again.knownOn(network).Stops() || again.knownOn("wifi elsewhere").Stops() {
		t.Error("the next run does not know where ways are stopped by their names")
	}
}

// XHTTP through a CDN over TCP is one of these ways too: its forms go in turn with
// those of the ways over a WebSocket, and wait as they do. Over HTTP/3 it is not, and
// straight to the server it goes by another road.
func TestTheFormsOfXHTTPThroughACDN(t *testing.T) {
	const network = "mobile 432-11"
	way := func(kind string, o map[string]any) config.Chain {
		o["server"], o["host"], o["path"] = "cdn.example.test:443", "cdn.example.test", "/x"
		return novraChain(t, kind, o)
	}
	as := func(form string) map[string]any { return map[string]any{"hello": map[string]any{"as": form}} }
	direct := way("xhttp", map[string]any{"fragment": false})
	direct = withoutOption(t, direct, "host")
	chains := []config.Chain{
		way("cdn", map[string]any{"fragment": false}),
		way("cdn", as(config.FormOOB)),
		way("cdn", as(config.FormDecoy)),
		way("cdn", map[string]any{"fragment": true}),
		way("xhttp", as(config.FormDecoy)), // 4
		way("xhttp", map[string]any{"fragment": false}),
		way("xhttp", as(config.FormOOB)),
		way("xhttp", map[string]any{"fragment": true}),
		way("xhttp", map[string]any{"http3": true, "first": "stun"}), // 8
		way("xhttp", map[string]any{"http3": true}),
		direct,
	}
	for i, c := range chains {
		if got := throughCDN(c); got != (i < 8) {
			t.Errorf("chain %d (%s) is one of these ways: %v", i, c.Stages(), got)
		}
	}
	e := &Engine{log: quietLog(), cfg: Config{Network: func() string { return network }}}
	e.noteHellos("p", chains)
	forms := func() (out []string) {
		for _, i := range e.orderFresh(chains, "", network, time.Now()) {
			if throughCDN(chains[i]) {
				out = append(out, chains[i].Session.Type+":"+chains[i].Session.Form())
			}
		}
		return out
	}
	if got := forms(); !slices.Equal(got, []string{"cdn:whole", "xhttp:whole", "cdn:pieces", "xhttp:pieces"}) {
		t.Errorf("where nothing was stopped: %v", got)
	}
	// Both learn from either.
	if e.helloFailed(network, chains[5], io.EOF, map[string]int{phase.Connect: 20}, false); !e.knownOn(network).Stops() {
		t.Fatal("XHTTP was cut at the name it showed, and the network is not known to")
	}
	want := []string{"cdn:whole", "xhttp:whole", "cdn:decoy", "xhttp:decoy", "cdn:oob", "xhttp:oob", "cdn:pieces", "xhttp:pieces"}
	if !decoy.Supported() {
		want = slices.DeleteFunc(want, func(f string) bool { return strings.HasSuffix(f, ":decoy") })
	}
	if got := forms(); !slices.Equal(got, want) {
		t.Errorf("once one was stopped: %v", got)
	}
	if now := e.CDNNow(config.Profile{ID: "p", Chains: chains[4:8]}); len(now) != 1 || now[0].Host != "cdn.example.test" || !now[0].Stops {
		t.Errorf("what holds for a server that has no other: %+v", now)
	}
}

// straightWay is a way straight to a server in a form: over TLS, or, of kind "xhttp",
// in requests; name is the name it asks for, "" for none.
func straightWay(t *testing.T, kind, server, name, form string) config.Chain {
	t.Helper()
	o := map[string]any{"server": server, "fragment": false}
	if name != "" {
		o["name"] = name
	}
	if kind == "xhttp" {
		o["path"] = "/x"
	}
	switch {
	case hellos.Hides(form):
		o["hello"], o["waits"] = map[string]any{"as": form}, true
		delete(o, "fragment")
	case form == config.FormPieces:
		o["fragment"] = true
	case form == config.FormSNI:
		o["fragment"] = map[string]any{"name_only": true}
	}
	return novraChain(t, kind, o)
}

// A way straight to a server over TLS, or in requests over it, is one of these too:
// its forms go in turn, each way's in the places it has, and those that hide its name
// wait until one that showed it was stopped there. What is stopped on the way to a
// CDN says nothing of them, nor they of it; over REALITY, QUIC and plain HTTP there
// are none.
func TestTheFormsStraightToAServer(t *testing.T) {
	const network = "mobile 432-11"
	at := func(kind, server, name string) (all []config.Chain) {
		for _, form := range []string{config.FormPieces, config.FormOOB, config.FormWhole, config.FormDecoy} {
			all = append(all, straightWay(t, kind, server, name, form))
		}
		return all
	}
	cdn := func(o map[string]any) config.Chain {
		o["server"], o["host"], o["path"] = "cdn.example.test:443", "cdn.example.test", "/x"
		return novraChain(t, "cdn", o)
	}
	quic := novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"})
	chains := slices.Concat(at("tls", "203.0.113.1:443", "a.example.test"), []config.Chain{
		quic, // 4
		cdn(map[string]any{"hello": map[string]any{"as": config.FormDecoy}}), cdn(map[string]any{"fragment": false}),
	}, at("tls", "203.0.113.7:443", "b.example.test"), at("xhttp", "203.0.113.1:8443", "")) // 7, 11
	for i, c := range chains {
		want := straight
		switch i {
		case 4:
			want = none
		case 5, 6:
			want = byCDN
		}
		if got := roadOf(c); got != want {
			t.Errorf("chain %d (%s) goes by %d, want %d", i, c.Stages(), got, want)
		}
	}
	web := straightWay(t, "xhttp", "203.0.113.1:443", "a.example.test", config.FormWhole)
	for what, c := range map[string]config.Chain{
		"HTTP/3": withOption(t, web, "http3", true), "plain HTTP": withOption(t, web, "plain", true),
		"REALITY": novraChain(t, "reality", map[string]any{"server": "203.0.113.1:443", "name": "www.example.test"}),
	} {
		if roadOf(c) != none {
			t.Errorf("one over %s is one of these ways", what)
		}
	}

	m := &helloMemory{}
	e := &Engine{log: quietLog(), cfg: Config{Memory: m, Network: func() string { return network }}}
	e.noteHellos("p", chains)
	is := func(what string, want ...int) {
		t.Helper()
		if !decoy.Supported() {
			want = slices.DeleteFunc(want, func(i int) bool { return formIs(chains[i], config.FormDecoy) })
		}
		if got := e.orderFresh(chains, "", network, time.Now()); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	is("where nothing was stopped", 2, 0, 4, 6, 9, 7, 13, 11)
	e.helloStopped(network, chains[6], "")
	is("once the CDN's was", 2, 0, 4, 6, 5, 9, 7, 13, 11)

	m = &helloMemory{}
	e = &Engine{log: quietLog(), cfg: Config{Memory: m, Network: func() string { return network }}}
	e.noteHellos("p", chains)
	e.helloFailed(network, chains[2], io.EOF, map[string]int{phase.Connect: 20}, false)
	if e.knownOn(network).Stops() || !e.knownOf(network, chains[13]).Stops() {
		t.Error("cut straight to the server: known to the ways through the CDN, or not to the others")
	}
	is("once one straight to a server was", 2, 3, 1, 0, 4, 6, 9, 10, 8, 7, 13, 14, 12, 11)
	e.newsOf(&session{}, network, chains[1], transport.WayNews{Held: true, Received: transport.ProofSize})
	if on := e.knownOn(network); on.Goes() != "" || on.Straight().Goes() != config.FormOOB {
		t.Errorf("the form that got through: %q through the CDN, %q straight", on.Goes(), on.Straight().Goes())
	}
	// In the next run too.
	e.keepHellos()
	again := &Engine{log: quietLog(), cfg: Config{Memory: m}}
	if on := again.knownOn(network); on.Stops() || !on.Straight().Stops() {
		t.Error("the next run does not know where ways straight to a server are stopped")
	}

	// How far a decoy goes that is set is to the CDN; and the CDN's addresses are its.
	e.ApplyCDN(config.CDNSettings{Addresses: []string{"203.0.113.77"}, TTL: 6, Names: []string{"mine.example.test"}, Split: 3})
	if ways := e.cdnWays(chains[3])(); ways.TTL != 0 || len(ways.Own) != 0 || ways.Known != e.knownOn(network).Straight() || ways.Split != 3 || !slices.Equal(ways.Names, []string{"mine.example.test"}) {
		t.Errorf("straight to the server: %+v", ways)
	}
	if ways := e.cdnWays(chains[5])(); ways.TTL != 6 || len(ways.Own) != 1 || ways.Known != e.knownOn(network) {
		t.Errorf("through the CDN: %+v", ways)
	}

	// What holds is told of a server that is reached straight alone, by its name, or
	// where it has none its address; the CDN's name is a server's that has one.
	for host, some := range map[string][]config.Chain{"a.example.test": chains[:5], "203.0.113.1": chains[11:], "cdn.example.test": chains} {
		if now := e.CDNNow(config.Profile{ID: "p", Chains: some}); len(now) != 1 || now[0].Host != host || !now[0].Stops || now[0].Split != 3 {
			t.Errorf("what holds for %s: %+v", host, now)
		}
	}
	if now := e.CDNNow(config.Profile{ID: "p", Chains: chains[4:7]}); len(now) != 1 || now[0].Stops {
		t.Errorf("what holds for a server behind a CDN alone: %+v", now)
	}

	// What a network does to a connection there it does to one in another form.
	for _, tc := range []struct {
		what  string
		a, b  config.Chain
		alike bool
	}{
		{"in another form", chains[2], chains[3], true},
		{"to another server", chains[2], chains[10], false},
		{"in requests", chains[2], chains[13], false},
		{"through a CDN", chains[2], chains[6], false},
	} {
		if alike(tc.a, tc.b) != tc.alike || alike(tc.b, tc.a) != tc.alike {
			t.Errorf("%s: alike is not %v", tc.what, tc.alike)
		}
	}
}

func formIs(c config.Chain, form string) bool { return c.Session.Form() == form }

// Straight to a server the forms go in turn where the network cuts the one that
// shows its name. Where that goes silent, as it began or after its first packets, it
// may be the server's own address that is stopped: the other ways go first then, and the
// forms of a way to another server keep their place. Whole over the other kind of session
// there it goes behind the others, as through a CDN.
func TestWhoseTurnItIsStraightToAServer(t *testing.T) {
	const network = "mobile 432-11"
	const whole, decoyed, split, pieces, web, elsewhere, quic = 0, 1, 2, 3, 4, 5, 6
	to := func(kind, server, form string) config.Chain {
		return straightWay(t, kind, server, "a.example.test", form)
	}
	chains := []config.Chain{
		to("tls", "203.0.113.1:443", config.FormWhole), to("tls", "203.0.113.1:443", config.FormDecoy), to("tls", "203.0.113.1:443", config.FormSplit),
		to("tls", "203.0.113.1:443", config.FormPieces), to("xhttp", "203.0.113.1:8443", config.FormWhole), to("tls", "203.0.113.9:443", config.FormPieces),
		novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"}),
	}
	all := []int{whole, decoyed, split, pieces, web, elsewhere, quic}
	const now, behind, wait = chain.InTurn, chain.Behind, chain.NotYet
	still := func() *phase.Phases { // one that TCP was made for some seconds ago
		p := phase.New()
		p.Mark(phase.Connect)
		time.Sleep(stillFor + 50*time.Millisecond)
		return p
	}
	stands := still()
	for _, tc := range []struct {
		what string
		told func(r *round)
		want []chain.Turn
	}{
		{"it began", func(r *round) {}, []chain.Turn{now, wait, wait, now, now, now, now}},
		{"it was cut", func(r *round) { r.stopped(chains[whole], true) }, []chain.Turn{now, now, now, now, behind, now, now}},
		{"it was not answered", func(r *round) { r.stopped(chains[whole], false) }, []chain.Turn{now, wait, wait, wait, behind, now, now}},
		{"it stands still", func(r *round) { r.begins(whole, chains[whole], stands) }, []chain.Turn{now, wait, wait, wait, behind, now, now}},
		{"it stands still, and all others were begun", func(r *round) {
			r.begins(whole, chains[whole], stands)
			for _, i := range []int{web, elsewhere, quic} {
				r.begins(i, chains[i], phase.New())
			}
		}, []chain.Turn{now, behind, behind, behind, now, now, now}},
		{"it was cut, and one behind a decoy not answered", func(r *round) {
			r.stopped(chains[whole], true)
			r.stopped(chains[decoyed], false)
		}, []chain.Turn{now, wait, wait, wait, behind, now, now}},
	} {
		e := &Engine{log: quietLog(), cfg: Config{Memory: &helloMemory{}}, raceAfter: time.Millisecond}
		r := newRound()
		r.begins(whole, chains[whole], phase.New())
		tc.told(r)
		turn := e.turns(network, r, func(i int) config.Chain { return chains[i] }, all, func(int) bool { return false })
		for i, want := range tc.want {
			if got := turn(i); got != want && (i == whole || !r.didBegin(i)) {
				t.Errorf("%s: chain %d, %s, has turn %d, want %d", tc.what, i, chains[i].Stages(), got, want)
			}
		}
	}
}

// withoutOption is c without one of its session's options, and withOption with
// another in its place.
func withoutOption(t *testing.T, c config.Chain, name string) config.Chain {
	return withOption(t, c, name, nil)
}

func withOption(t *testing.T, c config.Chain, name string, value any) config.Chain {
	t.Helper()
	var o map[string]any
	if err := json.Unmarshal(c.Session.Options, &o); err != nil {
		t.Fatal(err)
	}
	if o[name] = value; value == nil {
		delete(o, name)
	}
	st := config.Stage{Type: c.Session.Type}
	st.Options, _ = json.Marshal(o)
	c.Session = &st
	return c
}

// What a server gives for a mobile network, a provider or a country holds there
// alone, and what the user set before it.
func TestWhatAServerGivesForANetwork(t *testing.T) {
	chains := cdnChains(t, map[string]any{
		"names": []string{"all.example.test"}, "clean": []string{"203.0.113.9"}, "ttl": 7, "split": 1,
		"by": map[string]any{
			"432-11":  map[string]any{"names": []string{"mci.example.test"}, "clean": []string{"203.0.113.11"}, "forms": []string{"decoy", "whole"}},
			"AS64500": map[string]any{"names": []string{"isp.example.test"}},
			"IR":      map[string]any{"names": []string{"ir.example.test"}, "ttl": 9, "record": 4},
		},
	})
	m := &helloMemory{hintMemory: hintMemory{places: map[string]relay.Place{"wifi home": {Country: "IR", ASN: 64500}}}}
	network := "wifi elsewhere"
	e := &Engine{log: quietLog(), cfg: Config{Memory: m, Network: func() string { return network }}}
	e.noteHellos("p", chains)
	on := func(n string) transport.CDNWays {
		network, e.onNetwork.at = n, time.Time{}
		return e.cdnWays(chains[4])()
	}
	for n, want := range map[string]transport.CDNWays{
		"wifi elsewhere": {Names: []string{"all.example.test"}, Clean: []string{"203.0.113.9"}, TTL: 7, Record: 5},
		"wifi home":      {Names: []string{"isp.example.test"}, Clean: []string{"203.0.113.9"}, TTL: 9, Record: 4},
		// Never seen there by a server: its codes tell the country.
		"mobile 432-11": {Names: []string{"mci.example.test"}, Clean: []string{"203.0.113.11", "203.0.113.9"}, TTL: 9, Record: 4},
		"mobile 432-35": {Names: []string{"ir.example.test"}, Clean: []string{"203.0.113.9"}, TTL: 9, Record: 4},
		"mobile 240-01": {Names: []string{"all.example.test"}, Clean: []string{"203.0.113.9"}, TTL: 7, Record: 5},
	} {
		got := on(n)
		if got.Network != n || got.Known != e.knownOn(n) || !slices.Equal(got.Names, want.Names) || !slices.Equal(got.Clean, want.Clean) || got.TTL != want.TTL ||
			got.Split != 1 || got.Record != want.Record || len(got.Own) != 0 {
			t.Errorf("on %s: %+v, want %+v", n, got, want)
		}
	}
	// Two forms there, the decoy first, but only once one was stopped.
	if got := e.orderFresh(chains, "", "mobile 432-11", time.Now()); !slices.Equal(got, []int{2, 1}) {
		t.Errorf("the forms given for a network: %v", got)
	}
	e.knownOn("mobile 432-11").Stopped()
	if got := e.orderFresh(chains, "", "mobile 432-11", time.Now()); !slices.Equal(got, withDecoys(t, []int{4, 2, 1})) && decoy.Supported() {
		t.Errorf("the forms given for a network that stops ways: %v", got)
	}

	e.ApplyCDN(config.CDNSettings{Addresses: []string{"203.0.113.77"}, Names: []string{"mine.example.test"}, TTL: 5, Split: 3, Record: 9})
	if got := on("mobile 432-11"); !slices.Equal(got.Names, []string{"mine.example.test"}) || got.TTL != 5 || got.Split != 3 || got.Record != 9 || !slices.Equal(got.Own, []string{"203.0.113.77"}) || !slices.Equal(got.Clean, []string{"203.0.113.11", "203.0.113.9"}) {
		t.Errorf("what the user set does not go first: %+v", got)
	}
	e.ApplyCDN(config.CDNSettings{})
	if got := on("mobile 432-11"); !slices.Equal(got.Names, []string{"mci.example.test"}) {
		t.Errorf("not as given again: %+v", got)
	}

	// Given anew, it is as given now; and nothing given, what comes with Novra.
	e.noteHellos("p", cdnChains(t, nil))
	if got := on("mobile 432-11"); !slices.Equal(got.Names, hellos.Initial().Names) || len(got.Clean) != 0 {
		t.Errorf("nothing given any more: %+v", got)
	}
}

// Which failures say that a network stops ways by the names they show.
func TestWhatSaysThatNamesAreStopped(t *testing.T) {
	chains := cdnChains(t, nil)
	reset, silent := error(io.ErrUnexpectedEOF), error(context.DeadlineExceeded)
	page := fmt.Errorf("session cdn: TLS: %w", utls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"})
	connected := map[string]int{phase.Connect: 20}
	answered := map[string]int{phase.Connect: 20, phase.Answer: 40}
	for _, tc := range []struct {
		what       string
		chain      int
		err        error
		steps      map[string]int
		besides    bool
		may, stops bool
	}{
		{"cut at its first message", 1, reset, connected, false, true, true},
		{"cut in pieces", 0, reset, connected, false, true, true},
		{"cut once answered", 1, reset, answered, true, true, false},
		{"no answer, as the whole line", 1, silent, connected, false, true, false},
		{"no answer, while another had one", 1, silent, connected, true, true, true},
		{"no connection", 1, silent, nil, true, false, false},
		{"refused", 1, errors.New("connection refused"), connected, true, false, false},
		{"the account", 1, &noise.RefusedError{Reason: noise.Expired}, answered, true, false, false},
		{"a decoy cut", 4, reset, connected, true, true, false},
		{"an urgent byte cut", 3, reset, connected, true, true, false},
		{"another kind", 2, reset, connected, true, false, false},
		{"a page in its place", 1, page, answered, false, true, true},
		{"a page in its place, as Go says it", 1, fmt.Errorf("session cdn: TLS: %w", tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}), answered, false, true, true},
		{"a page in the place of an urgent byte", 3, page, answered, false, true, false},
		{"a page where another kind is asked for", 2, page, answered, false, false, false},
	} {
		e := &Engine{log: quietLog()}
		if may := e.helloFailed("n", chains[tc.chain], tc.err, tc.steps, tc.besides); may != tc.may || e.knownOn("n").Stops() != tc.stops {
			t.Errorf("%s: may be stopped %v, is %v", tc.what, may, e.knownOn("n").Stops())
		}
	}
}

// A name that was stopped gives way to the next, which says nothing of the way;
// once each was, it does.
func TestNamesTakeTurns(t *testing.T) {
	const network = "n"
	chains := cdnChains(t, map[string]any{"names": []string{"a.example.test", "b.example.test"}})
	e := &Engine{log: quietLog()}
	e.noteHellos("p", chains)
	c, s := chains[4], &session{}
	s.hold(config.Profile{ID: "p", Chains: chains})
	stopped := func(shown string) {
		e.newsOf(s, network, c, transport.WayNews{Lost: true, Counted: true, Choked: true, Err: errChoked, Lived: 3 * time.Second, Received: 9000, Shown: shown})
	}
	names := func() []string { return e.knownOn(network).Order([]string{"a.example.test", "b.example.test"}) }
	stopped("a.example.test")
	if got := names(); got[0] != "b.example.test" {
		t.Errorf("the name that was stopped is tried first again: %q", got)
	}
	if tl := e.tally(network, c, time.Now()); tl.Young != 0 || e.steady.tried(network, c) || e.knownOn(network).Stops() {
		t.Errorf("a name that was stopped counts against the way: %+v", tl)
	}
	e.newsOf(s, network, c, transport.WayNews{Held: true, Received: transport.ProofSize, Shown: "b.example.test"})
	if got := names(); got[0] != "b.example.test" {
		t.Errorf("the name that got through is not first: %q", got)
	}
	stopped("b.example.test")
	if got, tl := names(), e.tally(network, c, time.Now()); got[0] != "b.example.test" || tl.Young != 0 {
		t.Errorf("one that got through is not first once it was stopped, or that counts against the way: %q, %+v", got, tl)
	}
	// One that carried much was not stopped for its name.
	e.newsOf(s, network, c, transport.WayNews{Lost: true, Counted: true, Choked: true, Err: errChoked, Lived: 29 * time.Minute, Received: 100 << 20, Carried: 109 << 20, Shown: "b.example.test"})
	if got := names(); got[0] != "b.example.test" {
		t.Errorf("the name of a connection that carried 109 MB is blamed: %q", got)
	}
	stopped("b.example.test")
	if got, tl := names(), e.tally(network, c, time.Now()); got[0] != "a.example.test" || tl.Young == 0 {
		t.Errorf("each name was stopped, one of them twice in a row, and it does not count against the way: %q, %+v", got, tl)
	}
	// One that showed its own name.
	e.newsOf(s, network, chains[1], transport.WayNews{Lost: true, Counted: true, Choked: true, Err: errChoked, Lived: 3 * time.Second, Received: 9000})
	if !e.knownOn(network).Stops() {
		t.Error("a way that showed its name was stopped, and the network is not known to")
	}
}

// A report names the forms, but that behind a decoy only where one went: what
// went as it is is told as a hello that is whole.
func TestADecoyThatDidNotGoIsNotToldOf(t *testing.T) {
	chains := cdnChains(t, nil)
	went := map[string]int{phase.Connect: 20, phase.Decoy: 40, phase.Answer: 90}
	for _, tc := range []struct {
		chain int
		a     attempt
		form  string
	}{
		{4, attempt{phases: went}, "decoy"},
		{4, attempt{err: io.EOF, phases: map[string]int{phase.Connect: 20, phase.Decoy: 40}}, "decoy"},
		{4, attempt{phases: map[string]int{phase.Connect: 20, phase.Answer: 60}}, "whole"},
		{4, attempt{shown: "a.example.test"}, "decoy"},
		{3, attempt{phases: map[string]int{phase.Connect: 20}}, "oob"},
		{1, attempt{}, "whole"},
	} {
		try, ok := tryOf(chains[tc.chain], tc.a)
		if !ok || try.Way != "cdn" || try.Form != tc.form || try.Phases[phase.Decoy] != 0 {
			t.Errorf("chain %d, %+v: %+v", tc.chain, tc.a, try)
		}
	}
	if went[phase.Decoy] == 0 {
		t.Error("the try's own steps were changed")
	}
}

// The server is told which names were shown on the connections of a way, and how
// each fared: those that were cut or not answered as it was made, that of the
// connection it was made on once that is known, and what was shown since on others
// that came to nothing with the next that did not.
func TestTheNamesAreToldOf(t *testing.T) {
	const network = "n"
	chains := cdnChains(t, map[string]any{"names": []string{"a.example.test", "b.example.test"}})
	e := New(Config{Memory: &keptMemory{}, Network: func() string { return network }})
	c, s := chains[4], &session{settings: config.DefaultSettings()}
	ways := e.cdnWays(c)
	told := func() (out [][]relay.NameTry) {
		for _, u := range e.takeTries(c.Peer(), network, time.Now()) {
			if u.Try.Form != "decoy" {
				t.Errorf("told of as %q", u.Try.Form)
			}
			out = append(out, u.Try.Names)
		}
		return out
	}
	stopped := func(name string) relay.NameTry { return relay.NameTry{Name: name, Fate: relay.NameStopped} }

	// None got through.
	ways().NameFailed("a.example.test")
	ways().NameSilent("b.example.test")
	e.keepTry(s, network, c, attempt{err: io.EOF, phases: map[string]int{phase.Connect: 20, phase.Decoy: 40}})
	if got, want := told(), [][]relay.NameTry{{stopped("a.example.test"), {Name: "b.example.test", Fate: relay.NameSilent}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("of a try that failed: %+v", got)
	}

	// The second did, and what became of it is known later.
	ways().NameFailed("a.example.test")
	made := time.Now()
	e.madeWay(s, network, c, attempt{took: time.Second, phases: map[string]int{phase.Decoy: 40}, shown: "b.example.test"})
	if got := told(); got != nil {
		t.Errorf("told of before it is known: %+v", got)
	}
	e.fateOf(s, network, c, transport.WayNews{Held: true, Made: made, Received: transport.ProofSize, Lived: time.Minute, Shown: "b.example.test"})
	through := relay.NameTry{Name: "b.example.test", Fate: relay.NameThrough}
	if got, want := told(), [][]relay.NameTry{{stopped("a.example.test"), through}}; !reflect.DeepEqual(got, want) {
		t.Errorf("of one that got through: %+v", got)
	}

	// Another connection of the session's, stopped after its first packets.
	e.fateOf(s, network, c, transport.WayNews{Lost: true, Counted: true, Choked: true, Err: errChoked, Lane: 1, Made: made.Add(time.Second), Lived: 3 * time.Second, Received: 9000, Shown: "b.example.test"})
	if got, want := told(), [][]relay.NameTry{{stopped("b.example.test")}}; !reflect.DeepEqual(got, want) {
		t.Errorf("of one that was stopped: %+v", got)
	}

	// One of which nothing more is known.
	e.madeWay(s, network, c, attempt{took: time.Second, phases: map[string]int{phase.Decoy: 40}, shown: "a.example.test"})
	e.tellTheRest()
	if got, want := told(), [][]relay.NameTry{{{Name: "a.example.test"}}}; !reflect.DeepEqual(got, want) {
		t.Errorf("of one that was let go: %+v", got)
	}
	// Those of other ways, and of other networks, are not told with it.
	ways().NameFailed("a.example.test")
	e.keepTry(s, network, chains[1], attempt{err: io.EOF, phases: map[string]int{phase.Connect: 20}})
	e.keepTry(s, "other", c, attempt{err: io.EOF, phases: map[string]int{phase.Connect: 20, phase.Decoy: 20}})
	for _, u := range append(e.takeTries(c.Peer(), network, time.Now()), e.takeTries(c.Peer(), "other", time.Now())...) {
		if len(u.Try.Names) > 0 {
			t.Errorf("told with another: %+v", u)
		}
	}
}

// A way that got no further once TCP was made is one the network may have
// stopped, but not on a line that is as slow in all it does; nor one that is up,
// whose proof tells, or that has no TCP.
func TestAWayThatStandsStill(t *testing.T) {
	for _, tc := range []struct {
		at    map[string]int
		took  time.Duration
		still bool
	}{
		{map[string]int{phase.Connect: 140}, 2100 * time.Millisecond, false},
		{map[string]int{phase.Connect: 140}, 2200 * time.Millisecond, true},
		{map[string]int{phase.Name: 700, phase.Connect: 840, phase.Answer: 990}, 2900 * time.Millisecond, false},
		{map[string]int{phase.Name: 700, phase.Connect: 840, phase.Answer: 990}, 3 * time.Second, true},
		{map[string]int{phase.Connect: 900}, 4 * time.Second, false},
		{map[string]int{phase.Connect: 900}, 5 * time.Second, true},
		{map[string]int{phase.Connect: 140, phase.Up: 600}, 9 * time.Second, false},
		{map[string]int{phase.Name: 700}, 9 * time.Second, false},
	} {
		if got := stillAt(tc.at, tc.took); got != tc.still {
			t.Errorf("%v after %v: %v", tc.at, tc.took, got)
		}
	}
}

// What a round knows of the ways through a CDN it tries: whether the network may
// stop them by the names they show, whether one behind a decoy is under way, and
// which forms came to nothing over which kind of session.
func TestWhatARoundKnowsOfTheForms(t *testing.T) {
	way := func(kind, server string, o map[string]any) config.Chain {
		o["server"], o["host"], o["path"] = "cdn.example.test:443", "cdn.example.test", "/x"
		c := novraChain(t, kind, o)
		if server != "" {
			c = withOption(t, c, "server_key", strings.Repeat(server, 32))
		}
		return c
	}
	as := func(form string) map[string]any { return map[string]any{"hello": map[string]any{"as": form}} }
	whole := func() map[string]any { return map[string]any{"fragment": false} }
	quic := novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"})

	r := newRound()
	ended := r.begins(1, way("cdn", "", whole()), phase.New())
	if r.suspected(byCDN) || r.decoyWithin(byCDN, time.Hour) || !r.didBegin(1) || r.didBegin(2) {
		t.Error("suspected as it begins, or not seen to")
	}
	ended()
	decoy := way("cdn", "", as(config.FormDecoy))
	over := r.begins(2, decoy, phase.New())
	if !r.decoyWithin(byCDN, time.Hour) || r.decoyWithin(byCDN, 0) {
		t.Error("a decoy under way is not seen")
	}
	// Once it is up the others wait until it is told whether it carries, and not for
	// its next names.
	r.came(2)
	r.silentAfter(2, decoy, false)
	if !r.decoyWithin(byCDN, 0) {
		t.Error("one behind a decoy that is up is not waited for")
	}
	r.silentAfter(2, decoy, true)
	if r.decoyWithin(byCDN, 0) {
		t.Error("one that went silent is waited for")
	}
	over()
	r.begins(3, quic, phase.New())()
	r.stopped(quic, true)
	r.stopped(way("cdn", "", as(config.FormDecoy)), true)
	if r.suspected(byCDN) || r.decoyWithin(byCDN, time.Hour) {
		t.Error("a decoy that ended is under way, or says what a name that is seen would")
	}
	for _, tc := range []struct {
		what   string
		c      config.Chain
		beside bool
	}{
		{"the form over the other kind", way("xhttp", "", as(config.FormDecoy)), true},
		{"the form over the same kind", way("cdn", "", as(config.FormDecoy)), false},
		{"another form", way("xhttp", "", as(config.FormSplit)), false},
		{"the form to another server", way("xhttp", "ab", as(config.FormDecoy)), false},
	} {
		if got := r.stoppedBeside(tc.c); got != tc.beside {
			t.Errorf("%s: %v", tc.what, got)
		}
	}
	r.stopped(way("xhttp", "", whole()), true)
	if !r.suspected(byCDN) || !r.stoppedBeside(way("cdn", "", whole())) {
		t.Error("one that showed its name was stopped, and that is not known")
	}
	// In pieces, whether it says so or not.
	r.stopped(way("cdn", "", map[string]any{}), true)
	if !r.stoppedBeside(way("xhttp", "", map[string]any{"fragment": true})) {
		t.Error("the form that a way has without saying so is another")
	}

	// One that stands still, as long as it does.
	r = newRound()
	steps := phase.New()
	steps.Mark(phase.Connect)
	ended = r.begins(1, way("cdn", "", as(config.FormSplit)), steps)
	if r.stoppedBeside(way("xhttp", "", as(config.FormSplit))) {
		t.Error("a form that is just tried is one that came to nothing")
	}
	time.Sleep(stillFor + 50*time.Millisecond)
	if !r.stoppedBeside(way("xhttp", "", as(config.FormSplit))) || r.suspected(byCDN) {
		t.Error("one that stands still is not seen to, or says what a name that is seen would")
	}
	ended()
	if r.stoppedBeside(way("xhttp", "", as(config.FormSplit))) {
		t.Error("one that ended is known to stand still")
	}
}

// A round has nothing left but the next names of ways behind a decoy once each of its ways was
// tried, and no other but one over DNS is under way.
func TestWhereOnlyNamesAreLeft(t *testing.T) {
	form := func(as string) config.Chain {
		return novraChain(t, "xhttp", map[string]any{"server": "192.0.2.1:443", "host": "cdn.example.test", "path": "/x", "hello": map[string]any{"as": as}})
	}
	quic := novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"})
	dns := config.Chain{Carrier: config.Stage{Type: "dns"}}
	tries := []int{0, 1, 2}
	r, told := newRound(), 0
	r.oneMore = func() { told++ }
	is := func(when string, want bool) {
		t.Helper()
		if got := r.namesLeft(tries); got != want {
			t.Errorf("%s: %v", when, got)
		}
	}
	is("before any is tried", false)
	r.begins(0, form(config.FormWhole), phase.New())()
	is("one came to nothing", false)
	over := r.begins(1, form(config.FormDecoy), phase.New())
	is("one is behind its first name", false)
	r.renamed(1)
	is("behind its second, and another was not tried yet", false)
	split := r.begins(2, form(config.FormSplit), phase.New())
	is("that is tried", false)
	split()
	is("and came to nothing", true)
	r.begins(4, dns, phase.New())
	is("one over DNS is tried as well", true)
	other := r.begins(3, quic, phase.New())
	is("one of another kind is", false)
	other()
	is("and came to nothing", true)
	over()
	is("nothing at all is left", false)
	if told != 1 {
		t.Errorf("told %d times of one that is made again behind another name", told)
	}
}

// What is left of a round is called off where each of it hangs, once a way came up in it, to be
// stopped: not before one did, nor while anything is done in one of them, or one is up and it is
// yet to be told whether it carries, or goes by a time of its own.
func TestWhatIsLeftIsCalledOffWhereItHangs(t *testing.T) {
	const most = 10 * time.Second
	c := novraChain(t, "tls", map[string]any{"server": "203.0.113.2:443", "hello": map[string]any{"as": config.FormSplit}})
	dns := config.Chain{Carrier: config.Stage{Type: "dns"}}
	synctest.Test(t, func(t *testing.T) {
		r := newRound()
		type one struct {
			ctx         context.Context
			steps       *phase.Phases
			made, ended func()
		}
		begin := func(index int, c config.Chain) (o one) {
			o.steps = phase.New()
			o.ended = r.begins(index, c, o.steps)
			o.ctx, o.made = r.making(t.Context(), o.steps)
			return o
		}
		is := func(when string, want int) {
			t.Helper()
			if got := r.callOff(most); got != want {
				t.Errorf("%s: %d were called off, not %d", when, got, want)
			}
		}
		a, b := begin(1, c), begin(2, c)
		over := begin(3, dns)
		over.steps.Mark(phase.Connect)
		time.Sleep(time.Minute)
		is("nothing came up", 0)
		r.went(0, nil, proof{})
		up := begin(4, c)
		is("one has just begun", 0)
		up.made()
		time.Sleep(most)
		is("and is up, not told of yet", 0)
		up.ended()
		b.steps.Mark(phase.Connect)
		time.Sleep(most - time.Second)
		is("something was done in one nine seconds ago", 0)
		time.Sleep(time.Second)
		is("nothing was in either for ten", 2)
		for _, o := range []one{a, b} {
			if !errors.Is(context.Cause(o.ctx), errHangs) || why(errHangs) != "timeout" {
				t.Errorf("called off for %v", context.Cause(o.ctx))
			}
			o.made()
			o.ended()
		}
		if over.ctx.Err() != nil {
			t.Error("one over DNS, which has a race of its own, was called off")
		}
		is("nothing is left", 0)
	})
}

// Short connections are looked for beside the other ways once those of two were stopped after few
// packets, one of them with no name of its own to be seen; and a way behind a decoy that showed
// one name after another says as much, not one that showed the same again.
func TestWhatSaysThatConnectionsAreStoppedAfterFew(t *testing.T) {
	way := func(kind, form string) config.Chain {
		o := map[string]any{"server": "192.0.2.1:443", "host": "cdn.example.test", "path": "/x", "fragment": false}
		if hellos.Hides(form) {
			o["hello"] = map[string]any{"as": form}
		}
		return novraChain(t, kind, o)
	}
	type stop struct {
		kind, form, shown string
		packets           int
	}
	for _, tc := range []struct {
		what  string
		stops []stop
		ok    bool
	}{
		{"one way", []stop{{"cdn", config.FormWhole, "", 45}}, false},
		{"two that show their name", []stop{{"cdn", config.FormWhole, "", 45}, {"xhttp", config.FormWhole, "", 45}}, false},
		{"and one that does not", []stop{{"cdn", config.FormWhole, "", 45}, {"cdn", config.FormSplit, "", 45}}, true},
		{"a decoy", []stop{{"cdn", config.FormDecoy, "a.test", 45}}, false},
		{"the same again", []stop{{"cdn", config.FormDecoy, "a.test", 45}, {"cdn", config.FormDecoy, "a.test", 41}}, false},
		{"that showed another name", []stop{{"cdn", config.FormDecoy, "a.test", 45}, {"cdn", config.FormDecoy, "b.test", 41}}, true},
		{"after many packets", []stop{{"cdn", config.FormDecoy, "a.test", 45}, {"cdn", config.FormDecoy, "b.test", 700}}, false},
	} {
		r := newRound()
		for i, s := range tc.stops {
			c, p := way(s.kind, s.form), proof{}
			p.count.Passed = s.packets
			r.stoppedSoon(c, s.shown, p)
			r.went(i, nil, p)
		}
		if _, ok := r.takeShort(func(silentWay) int { return 1 }); ok != tc.ok {
			t.Errorf("%s: %v", tc.what, ok)
		}
	}
}

// Once a way whose own name was not to be seen came up and went silent after its
// first packets, those in two pieces are for the end of the round, over a WebSocket
// and XHTTP alike, and no others; one cut as it began, or one that showed its name,
// says nothing of that.
func TestWhatIsStoppedForMoreThanItsName(t *testing.T) {
	way := func(kind, form string) config.Chain {
		o := map[string]any{"server": "cdn.example.test:443", "host": "cdn.example.test", "path": "/x", "fragment": false}
		if hellos.Hides(form) {
			o["hello"] = map[string]any{"as": form}
		}
		return novraChain(t, kind, o)
	}
	inTwo := []string{config.FormSplit, config.FormDisorder, config.FormRecords}
	for _, tc := range []struct {
		what string
		told func(r *round)
		late bool
	}{
		{"nothing", func(r *round) {}, false},
		{"a way that showed its name went silent", func(r *round) { r.silentAfter(1, way("cdn", config.FormWhole), true) }, false},
		{"one behind a decoy was cut as it began", func(r *round) { r.stopped(way("cdn", config.FormDecoy), true) }, false},
		{"one straight to the server went silent", func(r *round) {
			r.silentAfter(1, novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"}), true)
		}, false},
		{"one behind a decoy went silent", func(r *round) { r.silentAfter(1, way("cdn", config.FormDecoy), true) }, true},
		{"one with an urgent byte is suspected of it, over XHTTP", func(r *round) { r.silentAfter(1, way("xhttp", config.FormOOB), false) }, true},
	} {
		r := newRound()
		tc.told(r)
		for _, kind := range []string{"cdn", "xhttp"} {
			for _, form := range []string{config.FormWhole, config.FormDecoy, config.FormOOB} {
				if r.late(way(kind, form)) {
					t.Errorf("%s: %s %s is for the end", tc.what, kind, form)
				}
			}
			for _, form := range inTwo {
				if got := r.late(way(kind, form)); got != tc.late {
					t.Errorf("%s: %s %s is for the end: %v", tc.what, kind, form, got)
				}
			}
		}
	}
}

// Whose turn it is in a round whose ways through a CDN come up and go silent: the
// forms that hide their name wait for the one that shows it; the others then until it
// is told whether one behind a decoy carries, which leaves the turn to the ways that
// are not through the CDN; and those in two pieces until all the others were begun.
// Where a name is cut as it is seen they keep their place.
func TestWhoseTurnItIs(t *testing.T) {
	const network = "mobile 432-11"
	way := func(kind, form string) config.Chain {
		o := map[string]any{"server": "cdn.example.test:443", "host": "cdn.example.test", "path": "/x", "fragment": false}
		if hellos.Hides(form) {
			o["hello"] = map[string]any{"as": form}
		}
		return novraChain(t, kind, o)
	}
	const whole, decoyed, oob, split, over2, quic = 0, 1, 2, 3, 4, 5
	chains := []config.Chain{way("cdn", config.FormWhole), way("cdn", config.FormDecoy), way("cdn", config.FormOOB), way("cdn", config.FormSplit),
		way("xhttp", config.FormSplit), novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"})}
	begin := func(e *Engine) (r *round, is func(when string, want ...chain.Turn)) {
		r = newRound()
		turn := e.turns(network, r, func(i int) config.Chain { return chains[i] }, []int{whole, decoyed, oob, split, over2, quic}, func(int) bool { return false })
		is = func(when string, want ...chain.Turn) {
			t.Helper()
			for i, w := range want {
				if got := turn(i); got != w && !r.didBegin(i) {
					t.Errorf("%s: %s has turn %d, want %d", when, chains[i].Stages(), got, w)
				}
			}
		}
		return r, is
	}
	const now, behind, wait = chain.InTurn, chain.Behind, chain.NotYet
	e := &Engine{log: quietLog(), cfg: Config{Memory: &helloMemory{}}, raceAfter: time.Millisecond}

	r, is := begin(e)
	is("at first", now, wait, wait, wait, wait, now)
	r.begins(whole, chains[whole], phase.New())
	r.stopped(chains[whole], true)
	is("the one that shows its name went silent", now, now, now, now, now, now)
	r.begins(decoyed, chains[decoyed], phase.New())
	time.Sleep(3 * e.raceAfter)
	r.came(decoyed)
	is("one behind a decoy is up", now, now, wait, wait, wait, now)
	r.silentAfter(decoyed, chains[decoyed], false)
	is("and silent, as it seems", now, now, wait, wait, wait, now)
	r.silentAfter(decoyed, chains[decoyed], true)
	is("and is", now, now, now, wait, wait, now)
	for _, i := range []int{oob, quic} {
		r.begins(i, chains[i], phase.New())
	}
	is("all others were begun", now, now, now, behind, behind, now)

	r, is = begin(e)
	r.begins(whole, chains[whole], phase.New())
	for _, i := range []int{whole, decoyed, split} {
		r.stopped(chains[i], true)
	}
	is("each was cut as it began", now, now, now, now, behind, now)
}

// What is learned of the names is in the memory once the engine ended, and nothing of it is
// written after: what learned it may end later.
func TestTheNamesAreKeptForTheLastTimeAsTheEngineEnds(t *testing.T) {
	m := &keptMemory{}
	e := New(Config{Registry: builtin.Registry(), Memory: m, Network: func() string { return "wifi" }})
	ctx, stop := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { e.Run(ctx); close(ended) }()
	known := e.knownOn("wifi")
	known.Failed("a.example.test")
	stop()
	<-ended
	last := string(m.Kept(hellosName))
	if !strings.Contains(last, "a.example.test") {
		t.Errorf("kept as it ended: %s", last)
	}
	known.Failed("b.example.test")
	e.keepHellos()
	if got := string(m.Kept(hellosName)); got != last {
		t.Errorf("written after it ended: %s", got)
	}
}
