// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
)

// What is kept of the way left off on: for ten minutes, on that network alone, in the next
// run too, and until a way connects there; and where the user put the ways in an order of
// their own, nothing of it counts.
func TestTheWayLeftOffOn(t *testing.T) {
	chains := []config.Chain{novraChain(t, "quic", nil), novraChain(t, "ssh", nil), novraChain(t, "reality", nil)}
	p := config.Profile{ID: "p", Chains: chains}
	all, now := []int{0, 1, 2}, time.Now()
	m := &helloMemory{}
	e := New(Config{Logger: quietLog(), Memory: m})
	is := func(what string, e *Engine, network string, at time.Time, tries []int, want int) {
		t.Helper()
		if got := e.leftOffOn(p, network, tries, at); got != want {
			t.Errorf("%s: chain %d, not %d", what, got, want)
		}
	}
	is("nothing is kept yet", e, "wifi", now, all, -1)
	e.setLeft("wifi", &chains[2], now)
	is("at once", e, "wifi", now, all, 2)
	is("nine minutes later", e, "wifi", now.Add(9*time.Minute), all, 2)
	is("elsewhere", e, "mobile 432-35", now, all, -1)
	is("it is not to be tried", e, "wifi", now, []int{0, 1}, -1)
	is("the next run", New(Config{Logger: quietLog(), Memory: m}), "wifi", now, all, 2)
	p.Chains[2].Old = true
	is("its server gives it no more", e, "wifi", now, all, -1)
	p.Chains[2].Old = false
	m.ordered = true
	is("an order of the user's own", e, "wifi", now, all, -1)
	m.ordered = false
	e.setLeft("", &chains[1], now)
	is("a network without a name", e, "", now, all, -1)
	e.setLeft("wifi", nil, now)
	is("a way connected there", e, "wifi", now, all, -1)
	is("and in the next run", New(Config{Logger: quietLog(), Memory: m}), "wifi", now, all, -1)
	e.setLeft("wifi", &chains[0], now)
	is("ten minutes later", e, "wifi", now.Add(10*time.Minute), all, -1)
}

// A way was not answered four times, and then had the session and did well; the user
// disconnects, and connects again: it is the first that is tried, where others come before
// it by what is known of them. One that the user has tried first is, however it did; and
// what another way connected after is no more kept.
func TestTheWayLeftOffOnIsTriedFirst(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	log := &lockedLog{}
	b.e = New(Config{Registry: builtin.Registry(), Memory: &helloMemory{hintMemory: hintMemory{hints: map[string]relay.Hints{}, places: map[string]relay.Place{}}},
		Network: func() string { return "test" }, Logger: slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.e.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stop(); <-stopped })
	connects := func(what string, options ConnectOptions, want int) {
		t.Helper()
		log.mu.Lock()
		log.b.Reset()
		log.mu.Unlock()
		b.options = options
		b.connect(t)
		if text := log.String(); !strings.Contains(text, fmt.Sprintf(`msg="trying a chain" chain=%d`, want)) || strings.Count(text, "trying a chain") != 1 {
			t.Errorf("%s: not chain %d alone was tried\n%s", what, want, text)
		}
		if got := b.e.Status().Chain; got != b.p.Chains[want].Stages() {
			t.Errorf("%s: connected over %s", what, got)
		}
	}
	fails := func(at int) {
		for range 4 {
			b.e.note("test", b.p.Chains[at], failedOnce, time.Now())
		}
	}
	fails(b.sshAt)
	connects("the user has one tried first that failed", ConnectOptions{First: b.p.Chains[b.sshAt].Digest()}, b.sshAt)
	if !b.ask() {
		t.Error("nothing is answered")
	}
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	connects("the way left off on", ConnectOptions{}, b.sshAt)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	connects("another that the user has tried first", ConnectOptions{First: b.p.Chains[b.xAt].Digest()}, b.xAt)
	b.e.left.mu.Lock()
	kept := len(b.e.left.on)
	b.e.left.mu.Unlock()
	if kept != 0 {
		t.Errorf("%d are kept once another connected", kept)
	}
}
