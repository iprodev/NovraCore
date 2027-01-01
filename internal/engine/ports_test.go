// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
	"github.com/iprodev/novracore/server"
)

// What a network lets a server's ports through is known by network and way, to the next run
// too; not on one without a name, nor a day later. And one none of whose ports was stopped
// yet goes by the way of its kind there that was let carry the most, or by what a release of
// before knew of all of them.
func TestPortLimitsAreKeptByNetworkAndWay(t *testing.T) {
	now := time.Now()
	learned := func(after int, at time.Time) udpway.Learned {
		at = at.UTC().Truncate(time.Second)
		return udpway.Learned{After: after, Known: 2, Stops: []udpway.Stop{{At: at, Packets: 3 * after, Call: true}}, Calls: 2, Plain: 3 * after, Judged: at}
	}
	plain := novraChain(t, "quic", map[string]any{"server": "s.example.org:443"})
	dns := novraChain(t, "quic", map[string]any{"server": "s.example.org:443", "first": "dns"})
	other := novraChain(t, "quic", map[string]any{"server": "o.example.org:443"})
	mem := &keptMemory{}
	raw, _ := json.Marshal(map[string]map[string]udpway.Learned{
		"mobile 432-11": {plain.Digest(): learned(15, now.Add(-2*time.Hour)), dns.Digest(): learned(9, now.Add(-time.Hour))},
		"wifi 1a2b":     {plain.Digest(): learned(20, now.Add(-time.Hour))},
		"wifi old":      {plain.Digest(): learned(25, now.Add(-25*time.Hour))},
	})
	mem.Keep(portsName, raw)
	raw, _ = json.Marshal(map[string]udpway.Learned{"wifi before": learned(12, now.Add(-time.Hour)), "wifi 1a2b": learned(31, now.Add(-time.Hour))})
	mem.Keep(oldPorts, raw)
	network := "mobile 432-11"
	e := New(Config{Memory: mem, Network: func() string { return network }})
	on := func(name string, c config.Chain) *udpway.Limits {
		network = name
		e.onNetwork.at = time.Time{} // looked at anew
		return e.envAlone(c).PortLimits()
	}
	for _, tc := range []struct {
		network string
		c       config.Chain
		after   int
	}{
		{"mobile 432-11", plain, 15}, {"mobile 432-11", dns, 9}, {"mobile 432-11", other, 15},
		{"wifi 1a2b", plain, 20}, {"wifi 1a2b", dns, 31},
		{"wifi before", plain, 12}, {"wifi before", other, 12},
		{"wifi old", plain, 0}, {"wifi new", plain, 0},
	} {
		l := on(tc.network, tc.c)
		if got := l.After(); got != tc.after || on(tc.network, tc.c) != l {
			t.Errorf("on %q %s is left after %d packets, not %d", tc.network, tc.c.Stages(), got, tc.after)
		}
	}
	there := e.limits.ports.nets[""]
	if there == nil {
		on("", plain)
		there = e.limits.ports.nets[""]
	}
	there.ways[plain.Digest()] = udpway.NewLimits(learned(30, now), nil, nil)
	if on("", plain).After() != 30 {
		t.Error("on one without a name it is not known for this run")
	}
	e.limits.ports.keep(e)
	var kept map[string]map[string]udpway.Learned
	if err := json.Unmarshal(mem.Kept(portsName), &kept); err != nil {
		t.Fatal(err)
	}
	if want := map[string]map[string]udpway.Learned{
		"mobile 432-11": {plain.Digest(): learned(15, now.Add(-2*time.Hour)), dns.Digest(): learned(9, now.Add(-time.Hour))},
		"wifi 1a2b":     {plain.Digest(): learned(20, now.Add(-time.Hour))},
	}; !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %+v, want %+v", kept, want)
	}
}

// How large the packets are to be that go over QUIC is known by network and way too, for a day, and of no
// other way there; nothing is where the user turned it off.
func TestPacketSizesAreKeptByNetworkAndWay(t *testing.T) {
	one := novraChain(t, "quic", map[string]any{"server": "s.example.org:443"})
	other := novraChain(t, "quic", map[string]any{"server": "o.example.org:443"})
	found := func(size int, ago time.Duration) udpway.Sized {
		return udpway.Sized{Size: size, At: time.Now().Add(-ago).UTC().Truncate(time.Second), Takes: true}
	}
	mem := &keptMemory{}
	want := map[string]map[string]udpway.Sized{"mobile 432-35": {one.Digest(): found(1000, time.Hour)}, "wifi 1a2b": {one.Digest(): found(800, 2*time.Hour)}}
	all := maps.Clone(want)
	all["wifi old"] = map[string]udpway.Sized{one.Digest(): found(800, 25*time.Hour)}
	raw, _ := json.Marshal(all)
	mem.Keep(sizesName, raw)
	network := ""
	e := New(Config{Memory: mem, Network: func() string { return network }})
	on := func(name string, c config.Chain) *udpway.Sizes {
		network = name
		e.onNetwork.at = time.Time{} // looked at anew
		return e.envAlone(c).Sizes()
	}
	for _, tc := range []struct {
		network     string
		c           config.Chain
		size, first int
	}{
		{"mobile 432-35", one, 1000, 1000}, {"mobile 432-35", other, 1200, 1200},
		{"wifi 1a2b", one, 800, 800}, {"wifi old", one, 1200, 1200}, {"wifi new", one, 1200, 1200},
	} {
		s := on(tc.network, tc.c)
		if s.Size() != tc.size || s.First(false) != tc.first || on(tc.network, tc.c) != s {
			t.Errorf("on %q packets have %d bytes, the first %d; not %d and %d", tc.network, s.Size(), s.First(false), tc.size, tc.first)
		}
	}
	if on("mobile 432-35", novraChain(t, "tls", map[string]any{"server": "s.example.org:443"})) != nil {
		t.Error("something is known of a way over TCP")
	}
	e.limits.sizes.keep(e)
	var kept map[string]map[string]udpway.Sized
	if err := json.Unmarshal(mem.Kept(sizesName), &kept); err != nil || !reflect.DeepEqual(kept, want) {
		t.Errorf("kept %+v, %v; want %+v", kept, err, want)
	}
	e.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	if on("mobile 432-35", one) != nil {
		t.Error("it is learned though the user turned that off")
	}
}

// How much a connection carries is learned by network and way: what the network does to one
// form says nothing for certain of another, nor of the same to another server; but one none
// of whose was stopped goes by its kind, and through a CDN is another kind than straight to
// the server, and over HTTP/3 than over TCP. Nothing is learned of a way over DNS, nor
// through another stage; and nothing at all where the user turned it off.
func TestLimitsAreLearnedByWay(t *testing.T) {
	network := "mobile 432-11"
	mem := &keptMemory{}
	e := New(Config{Memory: mem, Network: func() string { return network }})
	chains := map[string]config.Chain{
		"tls":              novraChain(t, "tls", map[string]any{"server": "s.example.org:443"}),
		"reality":          novraChain(t, "reality", map[string]any{"server": "s.example.org:443"}),
		"ssh":              novraChain(t, "ssh", map[string]any{"server": "s.example.org:22"}),
		"scrambled":        novraChain(t, "scrambled", map[string]any{"server": "s.example.org:443"}),
		"cdn":              novraChain(t, "cdn", map[string]any{"host": "cdn.example.org"}),
		"cdn split":        novraChain(t, "cdn", map[string]any{"host": "cdn.example.org", "hello": "split"}),
		"cdn elsewhere":    novraChain(t, "cdn", map[string]any{"host": "other.example.org"}),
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
		if (env.PortLimits != nil) != (name == "none, quic") {
			t.Errorf("%s: QUIC's ports are learned of: %v", name, env.PortLimits != nil)
		}
		over3 := strings.HasPrefix(name, "h3 ")
		if strings.HasPrefix(name, "none") {
			if env.Limits != nil || env.H3Limits != nil {
				t.Errorf("%s: something is learned", name)
			}
			continue
		}
		if over3 != (env.H3Limits != nil) || env.Limits == nil || env.Limits().Timed() != over3 {
			t.Errorf("%s: of its ports over HTTP/3 %v, of its connections %v", name, env.H3Limits != nil, env.Limits != nil)
			continue
		}
		if l := env.Limits(); seen[l] != "" || l != e.envAlone(c).Limits() {
			t.Errorf("%s has what %q has", name, seen[l])
		} else {
			seen[l] = name
		}
		if !over3 {
			continue
		}
		if l := env.H3Limits(); seen[l] != "" || l != e.envAlone(c).H3Limits() {
			t.Errorf("%s has what %q has", name, seen[l])
		} else {
			seen[l] = name
		}
	}

	// From the news of one the network stopped, to the next connections of the way, the
	// server told of it, and the next run; and the first guess of the others of its kind.
	news := transport.WayNews{Lost: true, Choked: true, Made: time.Now().Add(-9 * time.Second), Lived: 8 * time.Second, Received: 500 << 10,
		Count: wire.Count{Passed: 900, BytesUp: 100 << 10, BytesDown: 560 << 10}}
	s := &session{tell: make(chan bool, 1)}
	e.newsOf(s, network, chains["cdn"], news)
	e.newsOf(s, network, chains["cdn"], news)
	anew := func(e *Engine, name string) time.Duration {
		after, _, _ := e.envAlone(chains[name]).Limits().Renew()
		return after
	}
	if after, bytes, _ := e.envAlone(chains["cdn"]).Limits().Renew(); after != 4*time.Second || bytes != 330<<10 {
		t.Errorf("made anew after %v and %d KB", after, bytes>>10)
	}
	for name, want := range map[string]time.Duration{"cdn split": 4 * time.Second, "cdn elsewhere": 4 * time.Second, "tls": 0, "xhttp": 0} {
		if got := anew(e, name); got != want {
			t.Errorf("%s, of which none was stopped, is made anew after %v, not %v", name, got, want)
		}
	}
	if got, want := e.limitTold(network, chains["cdn"], nil), (&relay.Limit{Packets: 900, KB: 660, MS: 8000}); !reflect.DeepEqual(got, want) {
		t.Errorf("the server is told %+v, want %+v", got, want)
	}
	for _, name := range []string{"tls", "cdn split"} {
		if got := e.limitTold(network, chains[name], nil); got != nil {
			t.Errorf("of %s it is told %+v", name, got)
		}
	}
	// Its own, once one of its was stopped, says what it is by then: less, or more.
	soon := news
	soon.Lived, soon.Received, soon.Count = 2*time.Second, 280<<10, wire.Count{Passed: 450, BytesUp: 40 << 10, BytesDown: 280 << 10}
	e.newsOf(s, network, chains["cdn split"], soon)
	if a, b, c := anew(e, "cdn split"), anew(e, "cdn"), anew(e, "cdn elsewhere"); a != time.Second || b != 4*time.Second || c != 4*time.Second {
		t.Errorf("after one of split's was stopped sooner: split is made anew after %v, whole after %v, and one elsewhere after %v", a, b, c)
	}
	e.limits.conns.keep(e)
	next := New(Config{Memory: mem, Network: func() string { return network }})
	if a, b, c := anew(next, "cdn split"), anew(next, "cdn"), anew(next, "cdn elsewhere"); a != time.Second || b != 4*time.Second || c != 4*time.Second {
		t.Errorf("the next run has split made anew after %v, whole after %v, and one elsewhere after %v", a, b, c)
	}
	next.ApplyWays(config.WaysSettings{Learn: config.LearnOff})
	if next.envAlone(chains["cdn"]).Limits() != nil || next.envAlone(chains["none, quic"]).PortLimits() != nil {
		t.Error("turned off, it is learned all the same")
	}
	next.newsOf(s, network, chains["tls"], news)
	next.ApplyWays(config.WaysSettings{})
	if anew(next, "tls") != 0 {
		t.Error("something was learned while it was turned off")
	}
	network = "wifi 1a2b"
	next.onNetwork.at = time.Time{}
	if anew(next, "cdn") != 0 {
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

// Where the owner of the server turned it off, the engine says so once it is connected, for
// a client's switch to show it; and no more once they turn it on again.
func TestTheOwnersWordIsInTheStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	hemn, _ := server.NewUser("hemn")
	at, api := fmt.Sprintf("127.0.0.1:%d", freePort(t)), fmt.Sprintf("127.0.0.1:%d", freePort(t))
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundScrambled, Listen: at, Address: at, Secret: "ffeeddccbbaa99887766554433221100"}},
		Users:    []server.User{hemn},
		State:    "state.json",
		Learn:    config.LearnOff,
		API:      &server.API{Listen: api, Token: server.NewToken()},
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	srv, err := server.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(sctx) }()
	t.Cleanup(func() { stop(); <-done })
	waitFor(t, 10*time.Second, "the server listens", func() bool {
		conn, err := net.Dial("tcp", at)
		if err == nil {
			conn.Close()
		}
		return err == nil
	})
	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	mem := &hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{}}
	connected := func() (*Engine, func()) {
		e := New(Config{Registry: builtin.Registry(), Logger: testLog(t), Memory: mem, Network: func() string { return "wifi 1a2b" }})
		ectx, stop := context.WithCancel(ctx)
		over := make(chan struct{})
		go func() { e.Run(ectx); close(over) }()
		settings := config.DefaultSettings()
		settings.SOCKS5.Listen = "127.0.0.1:0"
		settings.Health.Targets, settings.Discovery.Enabled = nil, false
		if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		awaitThat(t, 20*time.Second, "not connected", func() bool { return e.Status().State == StateConnected })
		return e, func() { stop(); <-over }
	}
	e, end := connected()
	awaitThat(t, 20*time.Second, "that the owner turned it off is not said", func() bool { return e.Status().LearnOff })
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if e.Status().LearnOff {
		t.Error("it is said still with nothing connected")
	}
	end()

	req, _ := http.NewRequest(http.MethodPut, "http://"+api+"/api/learn", strings.NewReader(`{"learn":"auto"}`))
	req.Header.Set("Authorization", "Bearer "+f.API.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Body.Close(); resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /api/learn: %s", resp.Status)
	}
	// Known from the last time until the server is asked again.
	e, end = connected()
	defer end()
	awaitThat(t, 20*time.Second, "it is said to be off, though the owner turned it on", func() bool { return !e.Status().LearnOff })
}
