// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// freshMemory keeps hints and the fresh tallies, as the store does.
type freshMemory struct {
	hintMemory
	raw json.RawMessage
}

func (m *freshMemory) RememberFresh(raw json.RawMessage) error { m.raw = raw; return nil }
func (m *freshMemory) RecallFresh() json.RawMessage            { return m.raw }

func lateChains(t *testing.T) []config.Chain {
	return []config.Chain{
		novraChain(t, "tls", map[string]any{"server": "s.example.org:443"}),
		novraChain(t, "reality", map[string]any{"server": "s.example.org:8443", "name": "www.example.com"}),
		novraChain(t, "quic", map[string]any{"server": "s.example.org:443"}),
		novraChain(t, "xhttp", map[string]any{"server": "s.example.org:2053"}),
	}
}

// A tally fades by half in three hours, and believes the hints as much as
// two tries.
func TestTallyFades(t *testing.T) {
	now := time.Now()
	tl := Tally{OK: 4, Failed: 2, Young: 1, At: now}
	later := tl.faded(now.Add(3 * time.Hour))
	if math.Abs(later.OK-2) > 1e-9 || math.Abs(later.Failed-1) > 1e-9 || math.Abs(later.Young-0.5) > 1e-9 {
		t.Errorf("after three hours: %+v", later)
	}
	if s := (Tally{}).score(0.8); s != 0.8 {
		t.Errorf("nothing seen: %v, not the hint's", s)
	}
	// Lost young counts twice: 2 good, 1 young = 2 / (4 + 2) with no hint drawn to ½.
	if s := (Tally{OK: 2, Young: 1}).score(0.5); math.Abs(s-3.0/6) > 1e-9 {
		t.Errorf("connected twice, lost young once: %v", s)
	}
}

// What a device saw lately orders the ways: ways that failed or were lost
// young here lately go after those that connected and held; the one
// remembered goes first, but not once it did badly lately; with nothing
// seen, the hints' order holds; and it is all kept across runs, fading.
func TestOrderByWhatWasSeenLately(t *testing.T) {
	chains := lateChains(t)
	peer := chains[0].Peer()
	m := &freshMemory{hintMemory: hintMemory{hints: map[string]relay.Hints{peer: {
		Networks: map[string][]relay.WayDid{
			// The hints: tls best, then reality.
			"432-11": {{Way: "tls", Port: 443, OK: 9, Failed: 1}, {Way: "reality", Port: 8443, OK: 6, Failed: 2}},
		},
	}}, places: map[string]relay.Place{}}}
	e := &Engine{cfg: Config{Memory: m}}
	now := time.Now()
	net := "mobile 432-11"

	if got, want := e.orderFresh(chains, "", net, now), orderWith(chains, "", e.hintsFor(chains, net)); !reflect.DeepEqual(got, want) {
		t.Fatalf("nothing seen: %v, the hints say %v", got, want)
	}

	// Here, tls connects and dies within seconds, again and again (a
	// loss while the line stalled not counting); quic connects and holds.
	for k := range 3 {
		at := now.Add(time.Duration(k) * time.Minute)
		e.noteRace(net, chains, 0, nil, at)
		e.noteWay(net, chains[0], transport.WayNews{Lost: true, Lived: 5 * time.Second, Counted: true}, at.Add(5*time.Second))
		e.noteWay(net, chains[0], transport.WayNews{Lost: true, Lived: 5 * time.Second, Counted: true}, at.Add(6*time.Second)) // its other lane: one loss
		e.noteWay(net, chains[1], transport.WayNews{Lost: true, Lived: 5 * time.Second}, at.Add(5*time.Second))
	}
	e.noteRace(net, chains, 2, []failureOf{{3, errors.New("timeout")}}, now)
	e.noteWay(net, chains[2], transport.WayNews{Held: true}, now.Add(30*time.Minute))
	e.noteWay(net, chains[2], transport.WayNews{Held: true, Lane: 1}, now.Add(30*time.Minute)) // another lane's: once
	at := now.Add(31 * time.Minute)
	// Three losses, faded over half an hour (not six: lanes are one); the
	// connections they made count for nothing.
	if tl := e.tally(net, chains[0], at); tl.Young < 2.5 || tl.Young > 3 || tl.OK > 0.01 {
		t.Errorf("lost young: %+v", tl)
	}
	got := e.orderFresh(chains, chains[0].Digest(), net, at)
	if want := []int{2, 1, 3, 0}; !reflect.DeepEqual(got, want) {
		t.Errorf("after: %v, want %v (tls remembered but lost young, quic held, xhttp failed once)", got, want)
	}
	// Elsewhere nothing changed.
	if got := e.orderFresh(chains, "", "wifi elsewhere", at); got[0] != 0 {
		t.Errorf("another network: %v", got)
	}
	// A refusal (the account) and a race called off count for nothing.
	before := e.tally(net, chains[1], at)
	e.noteRace(net, chains, -1, []failureOf{{1, &noise.RefusedError{Reason: noise.Expired}}}, at)
	if e.tally(net, chains[1], at) != before {
		t.Error("a refusal counted against the way")
	}

	// Kept, and read back by another run; faded a day later, the hints
	// lead again.
	e.keepFresh()
	if len(m.raw) == 0 {
		t.Fatal("nothing kept")
	}
	again := &Engine{cfg: Config{Memory: m}}
	if got := again.orderFresh(chains, "", net, at); got[0] != 2 {
		t.Errorf("the next run: %v", got)
	}
	if got := again.orderFresh(chains, "", net, at.Add(36*time.Hour)); got[0] != 0 {
		t.Errorf("a day and a half later: %v, the hints' order", got)
	}
}

// The servers' hints of the last hours are believed before their 14 days:
// a way that worked all fortnight and fails since this morning goes after
// one that works now.
func TestRecentHintsFirst(t *testing.T) {
	chains := lateChains(t)
	peer := chains[0].Peer()
	m := &hintMemory{hints: map[string]relay.Hints{peer: {
		Networks: map[string][]relay.WayDid{
			"432-11": {
				{Way: "tls", Port: 443, OK: 40, Failed: 6, RecentOK: 0, RecentFailed: 6},
				{Way: "reality", Port: 8443, OK: 10, Failed: 10, RecentOK: 5, RecentFailed: 0},
			},
		},
	}}, places: map[string]relay.Place{}}
	e := &Engine{cfg: Config{Memory: m}}
	if got := e.orderFresh(chains, "", "mobile 432-11", time.Now()); got[0] != 1 {
		t.Errorf("%v: reality, which works now, not first", got)
	}
}
