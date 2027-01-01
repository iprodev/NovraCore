// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// ownMemory keeps hints, tallies, and what the engine keeps by name.
type ownMemory struct {
	hintMemory
	mu    sync.Mutex
	fresh json.RawMessage
	kept  map[string]json.RawMessage
}

func newOwnMemory() *ownMemory {
	return &ownMemory{hintMemory: hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{}}, kept: map[string]json.RawMessage{}}
}

// locked runs do with the memory held: an engine that runs reads and writes it from many sides.
func (m *ownMemory) locked(do func()) {
	m.mu.Lock()
	defer m.mu.Unlock()
	do()
}

func (m *ownMemory) RememberFresh(raw json.RawMessage) error {
	m.locked(func() { m.fresh = raw })
	return nil
}

func (m *ownMemory) RecallFresh() (raw json.RawMessage) {
	m.locked(func() { raw = m.fresh })
	return raw
}

func (m *ownMemory) Keep(name string, raw json.RawMessage) error {
	m.locked(func() { m.kept[name] = raw })
	return nil
}

func (m *ownMemory) Kept(name string) (raw json.RawMessage) {
	m.locked(func() { raw = m.kept[name] })
	return raw
}

func (m *ownMemory) RememberHints(peer string, h relay.Hints) (err error) {
	m.locked(func() { err = m.hintMemory.RememberHints(peer, h) })
	return err
}

func (m *ownMemory) RecallHints(peer string) (h relay.Hints, ok bool) {
	m.locked(func() { h, ok = m.hintMemory.RecallHints(peer) })
	return h, ok
}

func (m *ownMemory) RememberPlace(network string, p relay.Place) (err error) {
	m.locked(func() { err = m.hintMemory.RememberPlace(network, p) })
	return err
}

func (m *ownMemory) RecallPlace(network string) (p relay.Place, ok bool) {
	m.locked(func() { p, ok = m.hintMemory.RecallPlace(network) })
	return p, ok
}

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
// and that which was answered with none made goes after it, before what was not tried.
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
		if _, names := begin(e, chains[2]); !slices.Equal(names, []string{"c", "b", "a", "d"}) {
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
	if _, names := begin(e, chains[2]); !slices.Equal(names, []string{"b", "a", "c", "d"}) {
		t.Errorf("with other packets: %q", names)
	}

	// A way to a CDN tries several addresses, a moment apart: the log has one line for each
	// beginning, with how many it was, once the try is over or one is made.
	log := &lockedLog{}
	said := New(Config{Memory: m, Network: func() string { return network }, Logger: slog.New(slog.NewTextHandler(log, nil))})
	fs := said.learns(transport.Env{}, chains[4]).Firsts
	for _, at := range []string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "192.0.2.3:443"} {
		f := fs()
		f.To, _ = transport.ParseAddress(at)
		f.Tell("a", transport.FirstSilent)
		f.Tell("b", transport.FirstSilent)
	}
	if f := fs(); strings.Contains(log.String(), "beginning=") {
		t.Errorf("before it is over the log says:\n%s", log)
	} else if f.Tell("c", transport.FirstMade); true {
		for _, line := range []string{`written for this network" beginning=a way=h3 addresses=3`, `written for this network" beginning=b way=h3 addresses=3`, `a connection was made behind packets written for this network" beginning=c way=h3`} {
			if strings.Count(log.String(), line) != 1 {
				t.Errorf("not once in the log: %s\n%s", line, log)
			}
		}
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

// What was answered goes before what was not tried, though no connection was made behind it,
// and what was left unanswered again and again goes last; that behind which one was made last
// goes first whatever came after. Several addresses tried at once are one try, and it was
// answered where one of them was.
func TestTheOrderOfWhatWasWritten(t *testing.T) {
	was := ownRound
	t.Cleanup(func() { setKnobs(func() { ownRound = was }) })
	round := func(d time.Duration) { setKnobs(func() { ownRound = d }) }
	chains := ownChains(t)
	m := newOwnMemory()
	m.hints[chains[0].Peer()] = relay.Hints{Firsts: &firsts.Given{All: written("a", "b", "c", "turn", "new")}}
	var e *Engine
	begin := func() transport.Firsts { return e.learns(transport.Env{}, chains[2]).Firsts() }
	start := func() {
		e = m.engine()
		e.cfg.Network = func() string { return "mobile 432-11" }
	}
	in := func(when string, want ...string) {
		t.Helper()
		var names []string
		for _, r := range begin().List {
			names = append(names, r.Name)
		}
		if !slices.Equal(names, want) {
			t.Errorf("%s: %q, want %q", when, names, want)
		}
	}
	start()
	for n := range ownOften + 1 {
		f := begin()
		round(0) // each is another try than the one before
		for _, name := range []string{"a", "b", "c", "turn"} {
			f.Tell(name, transport.FirstSilent)
		}
		round(time.Hour) // the same one, to other addresses
		for _, name := range []string{"a", "b", "c", "a", "b", "c"} {
			f.Tell(name, transport.FirstSilent)
		}
		f.Tell("turn", transport.FirstAnswered)
		if n+1 < ownOften {
			in("tried a few times", "turn", "a", "b", "c", "new")
		} else {
			in("tried often", "turn", "new", "a", "b", "c")
		}
	}
	round(0)
	begin().Tell("b", transport.FirstMade)
	for range 10 {
		begin().Tell("b", transport.FirstSilent)
	}
	in("after a connection was made behind one", "b", "turn", "new", "a", "c")
	start()
	in("the application started anew", "b", "turn", "new", "a", "c")
	// Answered once, and not for long: that is not one that is answered.
	for range 100 {
		begin().Tell("turn", transport.FirstSilent)
	}
	start()
	in("after a hundred with no answer", "b", "new", "a", "c", "turn")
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

// What the owner writes reaches a client with its next connection, is tried by itself ahead of
// what else nothing is known of, and the server hears how it did, by its name.
func TestWhatIsWrittenIsTriedByItself(t *testing.T) {
	first, every, tell := checkFirst, checkEvery, tellEvery
	t.Cleanup(func() {
		checkFirst, checkEvery = first, every
		setKnobs(func() { tellEvery = tell })
	})
	setKnobs(func() { tellEvery = 200 * time.Millisecond })
	checkFirst, checkEvery = time.Second, [2]time.Duration{time.Hour, 2 * time.Hour}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	at := func(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }
	tlsAt, quicAt, webAt, shh := at(freePort(t)), at(freePort(t)), at(freePort(t)), at(freePort(t))
	hemn, _ := server.NewUser("hemn")
	f := &server.File{Exit: server.Exit{AllowPrivate: true}, Users: []server.User{hemn}, State: "state.json", Inbounds: []server.Inbound{
		{Type: server.InboundTLS, Listen: tlsAt, Address: tlsAt, Name: "novra.test", Forms: []string{config.FormWhole}},
		{Type: server.InboundSSH, Listen: shh, Address: shh, User: "ops", Secret: "a-long-enough-secret"},
		{Type: server.InboundXHTTP, Listen: webAt, Address: webAt, Name: "web.novra.test", Path: "/a-secret-path", HTTP3: true, HTTP3First: []string{config.FormWhole}, Forms: []string{config.FormWhole}},
		{Type: server.InboundQUIC, Listen: quicAt, Address: quicAt, Name: "quic.novra.test"},
	}}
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
	defer func() { stop(); <-done }()
	serving(t, srv)
	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo.Addr().String()}
	settings.Discovery.Enabled = false
	settings.Ways = config.WaysSettings{Mode: config.WaysOne}
	memory := newOwnMemory()
	// connected is what the server is told of the ways that are not the one in use, after a
	// connection that lasts till it was told of two; and whether a user interface was told
	// that the profile is not what it was.
	connected := func() (tried []relay.Try, told bool) {
		t.Helper()
		since := time.Now()
		e := New(Config{Registry: builtin.Registry(), Network: func() string { return "wifi:home" }, Memory: memory})
		sub := e.Subscribe()
		defer sub.Cancel()
		ectx, stopEngine := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() { e.Run(ectx); close(stopped) }()
		defer func() { stopEngine(); <-stopped }()
		var changed atomic.Bool
		go func() {
			for u := range sub.C {
				if u.Profile == p.ID {
					changed.Store(true)
				}
			}
		}()
		if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		awaitThat(t, 20*time.Second, "the server was not told of two other ways", func() bool {
			tried = nil
			for _, r := range srv.Reports(0, since) {
				for _, try := range r.Tries {
					if try.Way != "tls" {
						tried = append(tried, try)
					}
				}
			}
			return len(tried) >= 2
		})
		return tried, changed.Load()
	}
	tried, told := connected()
	for _, try := range tried {
		if try.Way == "quic" || strings.HasPrefix(try.Form, "h3") {
			t.Errorf("with nothing written %s %s was tried first", try.Way, try.Form)
		}
	}
	if told || len((&Engine{cfg: Config{Memory: memory}}).Unwritten(p.Chains)) != 2 {
		t.Error("with nothing written there are ways that begin so")
	}

	given := firsts.Given{All: written("as dns")}
	if err := srv.SetFirsts(given); err != nil {
		t.Fatal(err)
	}
	// The hints come with this connection, and the check after it.
	if tried, told = connected(); !told {
		t.Error("nobody was told that the profile has other ways now")
	}
	forms := map[string]bool{}
	for _, try := range tried {
		forms[try.Way+" "+try.Form] = try.OK && try.Texts == firsts.Digest(given.All) && len(try.Names) == 1 && try.Names[0].Name == "as dns" && try.Names[0].Fate != relay.NameSilent
	}
	if !forms["quic own"] || !forms["xhttp h3-own"] {
		t.Errorf("what was written was not tried, or not told of: %+v", tried)
	}
	if ways := (&Engine{cfg: Config{Memory: memory}}).Unwritten(p.Chains); len(ways) != 0 {
		t.Errorf("ways that begin so are said to have nothing: %v", ways)
	}
}
