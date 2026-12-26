// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
)

// What a network lets the server's ports through is known by network, to all
// the ways there, and to the next run; not on one without a name, nor a day
// later.
func TestPortLimitsAreKeptByNetwork(t *testing.T) {
	now := time.Now()
	learned := func(after int, at time.Time) udpway.Learned {
		at = at.UTC().Truncate(time.Second)
		return udpway.Learned{After: after, Known: 2, Stops: []udpway.Stop{{At: at, Packets: 3 * after, Call: true}}, Calls: 2, Plain: 3 * after, Judged: at}
	}
	mem := &keptMemory{}
	raw, _ := json.Marshal(map[string]udpway.Learned{
		"mobile 432-11": learned(15, now.Add(-2*time.Hour)),
		"wifi 1a2b":     learned(20, now.Add(-time.Hour)),
		"wifi old":      learned(25, now.Add(-25*time.Hour)),
	})
	mem.Keep(portsName, raw)
	network := "mobile 432-11"
	e := New(Config{Memory: mem, Network: func() string { return network }})
	on := func(name string) *udpway.Limits {
		network = name
		e.onNetwork.at = time.Time{} // looked at anew
		return e.envAlone(config.Chain{}).PortLimits()
	}
	if l := on("mobile 432-11"); l.Learned().After != 15 || on("mobile 432-11") != l {
		t.Errorf("on the mobile network: %+v", l.Learned())
	}
	if l := on("wifi old"); l.Learned().After != 0 {
		t.Errorf("a day later: %+v", l.Learned())
	}
	if l := on("wifi new"); l.Learned().After != 0 {
		t.Errorf("on a network not known: %+v", l.Learned())
	}
	ports := e.limits.ports[""]
	ports.nets[""] = udpway.NewLimits(learned(30, now), nil, nil)
	if on("").Learned().After != 30 {
		t.Error("on one without a name it is not known for this run")
	}
	ports.keep(e)
	var kept map[string]udpway.Learned
	if err := json.Unmarshal(mem.Kept(portsName), &kept); err != nil {
		t.Fatal(err)
	}
	if want := map[string]udpway.Learned{"mobile 432-11": learned(15, now.Add(-2*time.Hour)), "wifi 1a2b": learned(20, now.Add(-time.Hour))}; !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %+v, want %+v", kept, want)
	}
}

// How much a connection carries is learned by network and kind of way: what is learned
// through a CDN is not of a way straight to the server, nor of one over HTTP/3 of one
// over TCP; nothing of a way over DNS, nor through another stage; and nothing at all
// where the user turned it off.
func TestLimitsAreLearnedByKind(t *testing.T) {
	network := "mobile 432-11"
	mem := &keptMemory{}
	e := New(Config{Memory: mem, Network: func() string { return network }})
	chains := map[string]config.Chain{
		"tls":              novraChain(t, "tls", map[string]any{"server": "s.example.org:443"}),
		"reality":          novraChain(t, "reality", map[string]any{"server": "s.example.org:443"}),
		"ssh":              novraChain(t, "ssh", map[string]any{"server": "s.example.org:22"}),
		"scrambled":        novraChain(t, "scrambled", map[string]any{"server": "s.example.org:443"}),
		"cdn":              novraChain(t, "cdn", map[string]any{"host": "cdn.example.org"}),
		"xhttp":            novraChain(t, "xhttp", map[string]any{"host": "cdn.example.org"}),
		"xhttp-straight":   novraChain(t, "xhttp", map[string]any{"server": "s.example.org:443"}),
		"h3 h3":            novraChain(t, "xhttp", map[string]any{"host": "cdn.example.org", "http3": true}),
		"h3 h3-straight":   novraChain(t, "xhttp", map[string]any{"server": "s.example.org:443", "http3": true}),
		"none, quic":       novraChain(t, "quic", map[string]any{"server": "s.example.org:443"}),
		"none, dns":        novraChain(t, "dns", map[string]any{"zones": []string{"t.example.org"}}),
		"none, no session": {},
		"none, over another": func() config.Chain {
			c := novraChain(t, "tls", map[string]any{"server": "s.example.org:443"})
			c.Carrier.Type = "warp"
			return c
		}(),
	}
	seen := map[any]string{}
	for name, c := range chains {
		env := e.envAlone(c)
		if env.PortLimits() == nil {
			t.Errorf("%s: QUIC's ports are learned nothing of", name)
		}
		switch over3 := strings.HasPrefix(name, "h3 "); {
		case strings.HasPrefix(name, "none"):
			if env.Limits != nil || env.H3Limits != nil {
				t.Errorf("%s: something is learned", name)
			}
			continue
		case over3 != (env.H3Limits != nil) || over3 == (env.Limits != nil):
			t.Errorf("%s: over HTTP/3 %v, TCP %v", name, env.H3Limits != nil, env.Limits != nil)
			continue
		case over3:
			if l := env.H3Limits(); seen[l] != "" || l == env.PortLimits() || l != e.envAlone(c).H3Limits() {
				t.Errorf("%s has what %q has", name, seen[l])
			} else {
				seen[l] = name
			}
		default:
			if l := env.Limits(); seen[l] != "" || l != e.envAlone(c).Limits() {
				t.Errorf("%s has what %q has", name, seen[l])
			} else {
				seen[l] = name
			}
		}
	}

	// From the news of one the network stopped, to the ways of its kind there, the
	// server told of it, and the next run.
	news := transport.WayNews{Lost: true, Choked: true, Made: time.Now().Add(-9 * time.Second), Lived: 8 * time.Second, Received: 500 << 10,
		Count: wire.Count{Passed: 900, BytesUp: 100 << 10, BytesDown: 560 << 10}}
	s := &session{tell: make(chan bool, 1)}
	e.newsOf(s, network, chains["cdn"], news)
	e.newsOf(s, network, chains["cdn"], news)
	if after, bytes, _ := e.envAlone(chains["cdn"]).Limits().Renew(); after != 4*time.Second || bytes != 330<<10 {
		t.Errorf("made anew after %v and %d KB", after, bytes>>10)
	}
	if after, _, _ := e.envAlone(chains["tls"]).Limits().Renew(); after != 0 {
		t.Errorf("tls, of which none was stopped, is made anew after %v", after)
	}
	if got, want := e.limitTold(network, chains["cdn"], nil), (&relay.Limit{Packets: 900, KB: 660, MS: 8000}); !reflect.DeepEqual(got, want) {
		t.Errorf("the server is told %+v, want %+v", got, want)
	}
	if got := e.limitTold(network, chains["tls"], nil); got != nil {
		t.Errorf("of tls it is told %+v", got)
	}
	e.limits.conns["cdn"].keep(e)
	next := New(Config{Memory: mem, Network: func() string { return network }})
	if after, _, _ := next.envAlone(chains["cdn"]).Limits().Renew(); after != 4*time.Second {
		t.Errorf("the next run has it made anew after %v", after)
	}
	next.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	if env := next.envAlone(chains["cdn"]); env.Limits() != nil || env.PortLimits() != nil {
		t.Error("turned off, it is learned all the same")
	}
	next.newsOf(s, network, chains["tls"], news)
	next.ApplyWays(config.WaysSettings{})
	if after, _, _ := next.envAlone(chains["tls"]).Limits().Renew(); after != 0 {
		t.Error("something was learned while it was turned off")
	}
	network = "wifi 1a2b"
	next.onNetwork.at = time.Time{}
	if after, _, _ := next.envAlone(chains["cdn"]).Limits().Renew(); after != 0 {
		t.Error("it is known on another network")
	}
}

// Where the user set nothing it goes as each server's owner has it: with each new
// connection, and from the start of the next run; and what the user set goes before that.
func TestWhoSaysWhetherLimitsAreLearned(t *testing.T) {
	a, b := novraChain(t, "tls", map[string]any{"server": "a.example.org:443", "server_key": "b25l"}), novraChain(t, "tls", map[string]any{"server": "b.example.org:443", "server_key": "dHdv"})
	if a.Peer() == b.Peer() || a.Peer() == "" {
		t.Fatalf("%q and %q are to be two servers", a.Peer(), b.Peer())
	}
	mem := &hintMemory{hints: map[string]relay.Hints{a.Peer(): {Learn: config.LearnOff}}}
	e := New(Config{Memory: mem, Network: func() string { return "wifi 1a2b" }})
	is := func(when string, toA, toB bool) {
		t.Helper()
		if gotA, gotB := e.envAlone(a).Limits() != nil, e.envAlone(b).Limits() != nil; gotA != toA || gotB != toB {
			t.Errorf("%s: to the first it is learned: %v, to the second %v; want %v and %v", when, gotA, gotB, toA, toB)
		}
	}
	is("nothing said", true, true)
	e.ownersSaid([]config.Chain{a, b})
	is("the first server's owner turned it off", false, true)
	e.ApplyWays(config.WaysSettings{Learn: config.LearnAuto})
	is("and the user on", true, true)
	e.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	is("the user off", false, false)
	e.ApplyWays(config.WaysSettings{})
	e.ownerSays(a.Peer(), "")
	is("the owner on again", true, true)
	e.ownerSays(b.Peer(), config.LearnOff)
	is("the other's off", true, false)
}

// The server is told how often a QUIC way went on over another of its ports,
// how many the network had stopped, after how many packets each, and whether
// it helped that the next began as a call does.
func TestPortsAreTold(t *testing.T) {
	c := novraChain(t, "quic", map[string]any{"server": "s.example.org:443", "obfs": "x"})
	count := wire.Count{PacketsUp: 30, PacketsDown: 40, Ports: &wire.Ports{Moves: 12, Stops: 2, After: []int{45, 51}}}
	try, ok := tryOf(c, attempt{proof: proof{health: healthy, lived: time.Minute, count: count}})
	if !ok || try.Way != quicObfs || try.Moves != 12 || try.Stops != 2 || !reflect.DeepEqual(try.StopsAt, []int{45, 51}) {
		t.Errorf("told %+v", try)
	}
	raw, _ := json.Marshal(try)
	var back relay.Try
	if json.Unmarshal(raw, &back) != nil || !reflect.DeepEqual(back, try) {
		t.Errorf("as JSON: %s", raw)
	}
	for calls, want := range map[int]string{0: "", 1: "helped", -1: "no"} {
		count.Ports.Calls = calls
		if try, _ := tryOf(c, attempt{proof: proof{health: healthy, count: count}}); try.STUN != want {
			t.Errorf("whether ports that begin as calls help, %d, is told as %q", calls, try.STUN)
		}
	}
	count.Ports = nil
	if try, _ := tryOf(c, attempt{proof: proof{health: healthy, count: count}}); try.Moves != 0 || try.StopsAt != nil {
		t.Errorf("of a way that kept its port: %+v", try)
	}
}
