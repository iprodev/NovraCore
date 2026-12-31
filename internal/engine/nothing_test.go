// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/relay"
	"golang.org/x/net/dns/dnsmessage"
)

// overDNSChain is a way over DNS.
func overDNSChain(t *testing.T) config.Chain {
	t.Helper()
	c := novraChain(t, "noise-kcp", nil)
	c.Carrier.Type = "dns"
	if !c.OverDNS() {
		t.Fatal("it is not over DNS")
	}
	return c
}

// A try that nobody answers is given up ten seconds after it last got any further, one over
// WebRTC after fifteen, and one over DNS after twenty. One that somebody answered is not,
// however long it takes; nor is one whose TCP takes five seconds.
func TestATryThatNobodyAnswersIsGivenUp(t *testing.T) {
	quic, rtc, dns := novraChain(t, "quic", nil), novraChain(t, "webrtc", nil), overDNSChain(t)
	warp := config.Chain{Exit: config.Stage{Type: "wireguard"}, Carrier: config.Stage{Type: "direct"}}
	at := func(after time.Duration, do func(ctx context.Context)) func(context.Context) {
		return func(ctx context.Context) {
			select {
			case <-time.After(after):
				do(ctx)
			case <-ctx.Done():
			}
		}
	}
	name := func(ctx context.Context) { phase.Mark(ctx, phase.Name) }
	made := func(ctx context.Context) { phase.Mark(ctx, phase.Connect) }
	for _, tc := range []struct {
		what  string
		c     config.Chain
		does  func(context.Context)
		after time.Duration // zero: it is not given up
	}{
		{"nothing at all", quic, func(context.Context) {}, 10 * time.Second},
		{"its name found after three seconds", quic, at(3*time.Second, name), 13 * time.Second},
		{"another connection begun after nine", quic, at(9*time.Second, phase.Moves), 19 * time.Second},
		{"TCP made after five seconds", quic, at(5*time.Second, made), 0},
		{"TCP made after nine and a half", quic, at(9500*time.Millisecond, made), 0},
		{"a packet that came", quic, func(ctx context.Context) {
			began := time.Now()
			phase.Listen(ctx, func() (phase.Whom, time.Time) {
				if time.Since(began) >= 5*time.Second {
					return phase.Outside, time.Time{}
				}
				return phase.Nobody, time.Time{}
			})
		}, 0},
		{"WebRTC", rtc, func(context.Context) {}, 15 * time.Second},
		{"DNS", dns, func(context.Context) {}, 20 * time.Second},
		{"DNS, a resolver that said no after twelve seconds", dns, at(12*time.Second, func(ctx context.Context) { phase.Heard(ctx, phase.Inside) }), 32 * time.Second},
		{"DNS, its session made after five", dns, at(5*time.Second, func(ctx context.Context) { phase.Mark(ctx, phase.Handshake) }), 20 * time.Second},
		{"DNS, one that says something every fifteen", dns, func(ctx context.Context) {
			for {
				select {
				case <-time.After(15 * time.Second):
					phase.Heard(ctx, phase.Inside)
				case <-ctx.Done():
					return
				}
			}
		}, 0},
		{"DNS, up after fifteen", dns, at(15*time.Second, func(ctx context.Context) { phase.Mark(ctx, phase.Up) }), 0},
		{"where Novra's server is not", warp, func(context.Context) {}, 0},
	} {
		t.Run(tc.what, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began, steps := time.Now(), phase.New()
				ctx, over := whileAnswered(phase.With(t.Context(), steps), tc.c, steps)
				defer over()
				go tc.does(ctx)
				select {
				case <-ctx.Done():
					if took := time.Since(began); took != tc.after || !errors.Is(context.Cause(ctx), errNothing) {
						t.Errorf("given up after %v (%v), not %v", took, context.Cause(ctx), tc.after)
					}
				case <-time.After(buildTimeout):
					if tc.after != 0 {
						t.Errorf("not given up in %v", buildTimeout)
					}
				}
			})
		})
	}
	if why(errNothing) != "timeout" {
		t.Errorf("the server is told %q", why(errNothing))
	}
}

// Where no connection to the CDN could be made in a round, what goes there hidden behind
// something else is not tried in it; where one was, it has its turn as ever. The ways
// straight to the server are none of the CDN's.
func TestWhatIsHiddenIsNotTriedWhereNothingGetsThere(t *testing.T) {
	const network = "mobile 432-11"
	way := func(kind, form string) config.Chain {
		o := map[string]any{"server": "cdn.example.test:443", "host": "cdn.example.test", "path": "/x", "fragment": false}
		if hellos.Hides(form) {
			o["hello"] = map[string]any{"as": form}
		}
		return novraChain(t, kind, o)
	}
	const whole, decoyed, split, web, webSplit, quic = 0, 1, 2, 3, 4, 5
	chains := []config.Chain{way("cdn", config.FormWhole), way("cdn", config.FormDecoy), way("cdn", config.FormSplit),
		way("xhttp", config.FormWhole), way("xhttp", config.FormSplit), novraChain(t, "quic", map[string]any{"server": "203.0.113.2:443"})}
	all := []int{whole, decoyed, split, web, webSplit, quic}
	e := &Engine{log: quietLog(), cfg: Config{Memory: &helloMemory{}}, raceAfter: time.Millisecond}
	r := newRound()
	turn := e.turns(network, r, func(i int) config.Chain { return chains[i] }, all, func(int) bool { return false })
	is := func(when string, want map[int]chain.Turn) {
		t.Helper()
		for i, w := range want {
			if got := turn(i); got != w {
				t.Errorf("%s: %s has turn %d, want %d", when, chains[i].Stages(), got, w)
			}
		}
	}
	is("at first", map[int]chain.Turn{decoyed: chain.NotYet, split: chain.NotYet, web: chain.InTurn, webSplit: chain.NotYet, quic: chain.InTurn})
	one, two := phase.New(), phase.New()
	ended := r.begins(whole, chains[whole], one)
	r.begins(web, chains[web], two)
	ended()
	is("no TCP was made for one", map[int]chain.Turn{decoyed: chain.Never, split: chain.Never, webSplit: chain.Never, quic: chain.InTurn})
	if r.answeredBy() != phase.Nobody {
		t.Error("somebody answered")
	}
	two.Mark(phase.Connect)
	is("it was for the other", map[int]chain.Turn{decoyed: chain.NotYet, split: chain.NotYet, webSplit: chain.NotYet, quic: chain.InTurn})
	if r.answeredBy() != phase.Outside {
		t.Error("nobody answered")
	}
}

// looksAt has the engine see one network after another.
func looksAt(e *Engine, looks ...netLook) {
	for _, l := range looks {
		e.cfg.look = func() netLook { return l }
		e.look()
	}
}

func lookOf(name, v4, v6 string) netLook {
	l := netLook{name: name}
	if v4 != "" {
		l.v4 = netip.MustParseAddr(v4)
	}
	if v6 != "" {
		l.v6 = netip.MustParsePrefix(v6)
	}
	return l
}

// The log has a line for each change of the network and none for the rest of what the system
// says of it: which operator's it is, and which addresses there are; and of one that is not
// a mobile network neither a name nor an address.
func TestTheNetworkTheDeviceIsOn(t *testing.T) {
	log := &lockedLog{}
	e := New(Config{Logger: slog.New(slog.NewTextHandler(log, nil))})
	turned, _ := e.nextNetwork()
	mobile := lookOf("mobile 432-35", "192.0.2.10", "")
	both := lookOf("mobile 432-35", "192.0.2.10", "2001:db8:1::/64")
	home := lookOf("", "192.0.2.200", "2001:db8:2::/64")
	line := func() string {
		t.Helper()
		s := log.String()
		log.mu.Lock()
		log.b.Reset()
		log.mu.Unlock()
		if n := strings.Count(s, "\n"); n > 1 {
			t.Errorf("%d lines:\n%s", n, s)
		}
		_, s, _ = strings.Cut(strings.TrimSpace(s), "msg=")
		return s
	}
	for _, tc := range []struct {
		see     netLook
		changes int
		line    string
	}{
		{mobile, 0, `"the network the device is on" on=mobile operator=432-35 ipv4=true ipv6=false`},
		{mobile, 0, ""},
		{both, 0, `"the network the device is on gives it other addresses" on=mobile operator=432-35 ipv4=true ipv6=true`},
		{both, 0, ""},
		{home, 1, `"the device is on another network, or on one again" on="Wi-Fi or cable" ipv4=true ipv6=true`},
		{lookOf("", "192.0.2.200", "2001:db8:2::/64"), 1, ""},
		{netLook{}, 1, ""}, // it may be between two
		{netLook{}, 1, `"the device is on no network"`},
		{netLook{}, 1, ""},
		{home, 2, `"the device is on another network, or on one again" on="Wi-Fi or cable" ipv4=true ipv6=true`},
		{netLook{}, 2, ""},
		{both, 3, `"the device is on another network, or on one again" on=mobile operator=432-35 ipv4=true ipv6=true`},
		{lookOf("mobile 432-35", "192.0.2.77", "2001:db8:1::/64"), 4, `"the device is on another network, or on one again" on=mobile operator=432-35 ipv4=true ipv6=true`},
		{lookOf("mobile 432-11", "192.0.2.77", "2001:db8:1::/64"), 5, `"the device is on another network, or on one again" on=mobile operator=432-11 ipv4=true ipv6=true`},
		{lookOf("mobile 432-11", "", "2001:db8:1::/64"), 5, `"the network the device is on gives it other addresses" on=mobile operator=432-11 ipv4=false ipv6=true`},
	} {
		looksAt(e, tc.see)
		_, changes := e.nextNetwork()
		if got := line(); got != tc.line || changes != tc.changes {
			t.Errorf("%+v: the log has %s, %d changes; want %s, %d", tc.see, got, changes, tc.line, tc.changes)
		}
		select {
		case <-turned:
			if changes == 0 {
				t.Error("it is told of a change that was none")
			}
		default:
			if changes > 0 {
				t.Error("it is not told of a change")
			}
		}
	}
}

// Which country the device is in: where the server saw it on this network, else what a
// mobile network's codes say, else where a server last saw it.
func TestTheCountryOfANetwork(t *testing.T) {
	c := novraChain(t, "quic", nil)
	chains := []config.Chain{c}
	m := &hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{"wifi": {Country: "SE"}}}
	e := &Engine{log: quietLog(), cfg: Config{Memory: m}}
	for network, want := range map[string]string{"wifi": "SE", "mobile 432-35": "IR", "another": ""} {
		if got := e.countryOn(network, chains); got != want {
			t.Errorf("%s: %q, not %q", network, got, want)
		}
	}
	m.hints[c.Peer()] = relay.Hints{You: relay.Place{Country: "IR"}}
	if got := e.countryOn("another", chains); got != "IR" {
		t.Errorf("where a server saw it last: %q", got)
	}
	if got := (&Engine{}).countryOn("mobile 432-35", chains); got != "IR" {
		t.Errorf("with no memory: %q", got)
	}
}

// Of rounds in a row in which nobody answered the tries of the first alone are told of; of
// one in which somebody did, and of another network, they are again. One that ends after its
// round is told of as any.
func TestTheTriesOfASilentRoundAreToldOnce(t *testing.T) {
	c := novraChain(t, "quic", nil)
	e := &Engine{log: quietLog()}
	s := &session{}
	made := func(network string, answered bool) {
		now := newRound()
		now.network = network
		steps := phase.New()
		ended := now.begins(0, c, steps)
		if answered {
			steps.Mark(phase.Answer)
		}
		ended()
		e.failedTry(s, now, c, attempt{err: errNothing})
		e.sortOut(now)
	}
	kept := func() int { return len(e.untold.list) }
	for n, tc := range []struct {
		network  string
		answered bool
		kept     int
	}{{"a", false, 1}, {"a", false, 1}, {"a", false, 1}, {"b", false, 2}, {"b", false, 2}, {"b", true, 3}, {"b", false, 4}, {"b", false, 4}} {
		if made(tc.network, tc.answered); kept() != tc.kept {
			t.Fatalf("round %d: %d are kept, not %d", n+1, kept(), tc.kept)
		}
	}
	late := newRound()
	e.sortOut(late)
	e.failedTry(s, late, c, attempt{err: errNothing})
	if kept() != 5 {
		t.Errorf("%d are kept with one that ended after its round", kept())
	}
}

// refusingResolver answers every query with an error, but for a name of Iran's own, which it
// has an address for.
func refusingResolver(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			m.Response, m.RCode, m.Additionals = true, dnsmessage.RCodeServerFailure, nil
			if q := m.Questions[0]; q.Name.String() == insideName {
				m.RCode = dnsmessage.RCodeSuccess
				m.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 9}}}}
			}
			if out, err := m.Pack(); err == nil {
				pc.WriteTo(out, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// The search nobody answers is not counted: the next try makes it again. One that is
// answered, whatever is said, is, for ten minutes.
func TestASearchThatNobodyAnswersIsNotCounted(t *testing.T) {
	dead, _ := silentAt(t)
	b := newItsBench(t)
	c := b.with(b.at, dead).Chains[0]
	tun, err := discover.TunnelOf(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		what    string
		system  []string // where it is searched for
		counted bool
	}{
		{"nobody answers", []string{dead}, false},
		{"one says no", []string{refusingResolver(t)}, true},
	} {
		b.e.cfg.Resolvers = func() []string { return tc.system }
		s := &session{settings: b.set}
		s.has.Store(&held{Profile: config.Profile{ID: tc.what}})
		ctx := phase.With(b.ctx, phase.New())
		if found := b.e.search(ctx, s, 0, tun, nil, "wifi", c.Digest()); len(found) != 0 {
			t.Fatalf("%s: found %v", tc.what, found)
		}
		again := b.e.searches.may(tc.what+"\x00wifi\x00"+c.Digest(), b.e.searchEvery)
		if again == tc.counted {
			t.Errorf("%s: may it be made again: %v\n%s", tc.what, again, b.log)
		}
	}
	if text := b.log.String(); strings.Count(text, "not one resolver answered the search") != 1 {
		t.Errorf("the log:\n%s", text)
	}
}
