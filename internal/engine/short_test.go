// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// connectedOver connects the bench's engine, TLS being tried first, and returns
// the first way it says it is connected over, how long that took, and the way it
// is on, answering, a moment later.
func (b *kindsBench) connectedOver(t *testing.T) (first string, took time.Duration, then string) {
	t.Helper()
	began := time.Now()
	b.options.First = b.p.Chains[b.tlsAt].Digest()
	b.connect(t)
	first, took = b.e.Status().Chain, time.Since(began)
	b.askBeside(10 * time.Second)
	for end := began.Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if st := b.e.Status(); st.State == StateConnected && st.Chain != b.tlsStages && b.ask() {
			return first, took, st.Chain
		}
	}
	return first, took, b.e.Status().Chain
}

// A network stops every connection over TLS after 80 KB: more than a way is
// filled with before it is taken. The first time there one is taken, and left
// for another way within 10 s; and after that, for another profile too, the
// engine says it is connected only over a way that goes on. (Where what a connection
// carries is not learned: goshort_test.go has what is done where it is.)
func TestAWayStoppedSoonAfterItWasTaken(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	// (What is learned of the kind has it tried after the others, on every profile.)
	b.settings.Ways.Learn = config.LearnOff
	b.e.ApplyWays(b.settings.Ways)
	b.tls.most.Store(80 << 10)
	began := time.Now()
	first, took, then := b.connectedOver(t)
	t.Logf("the first time: connected over %s after %v, and on %s after %v", first, took.Round(10*time.Millisecond), then, time.Since(began).Round(10*time.Millisecond))
	if d := time.Since(began); then == b.tlsStages || d > 10*time.Second {
		t.Errorf("on %s after %v", then, d.Round(10*time.Millisecond))
	}
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	// Another profile, on the same network: nothing is known of its ways.
	b.e.steady.mu.Lock()
	b.e.steady.nets = nil
	b.e.steady.mu.Unlock()
	again := newLineWay(t, b.tls.target, 0)
	again.most.Store(80 << 10)
	b.p.ID = "another"
	b.p.Chains = slices.Clone(b.p.Chains)
	b.p.Chains[b.tlsAt] = through(t, b.p.Chains[b.tlsAt], again.addr())
	first, took, then = b.connectedOver(t)
	t.Logf("the next: connected over %s after %v, and on %s", first, took.Round(10*time.Millisecond), then)
	if first == b.tlsStages || took > 10*time.Second {
		t.Errorf("said to be connected over %s after %v", first, took.Round(10*time.Millisecond))
	}
	if again.made.Load() == 0 {
		t.Error("the way that stops was not tried: nothing was tested")
	}
}

// How much the ways made on a network are filled with before they are taken, by
// what others had brought there that were stopped soon after: kept between runs,
// for a day, and until a way like them brings more than any is filled with.
func TestHowMuchAWayIsFilledWith(t *testing.T) {
	const kb = 1 << 10
	now := time.Now()
	cdn := func(host string) config.Chain {
		return steadyChain(t, "cdn", host+":443", map[string]any{"host": host})
	}
	xhttp := steadyChain(t, "xhttp", "x.example:443", map[string]any{"host": "x.example"})
	ssh := steadyChain(t, "ssh", "192.0.2.1:22", nil)
	chains := []config.Chain{cdn("a.example"), ssh, xhttp}
	e := &Engine{log: slog.New(slog.DiscardHandler)}
	is := func(want uint64, order ...int) {
		t.Helper()
		if got := e.proofSize("net", now); got != want {
			t.Errorf("filled with %d KB, not %d", got/kb, want/kb)
		}
		if got := e.shortLast("net", chains, []int{0, 1, 2}, now); !slices.Equal(got, order) {
			t.Errorf("in the order %v, not %v", got, order)
		}
	}
	is(64*kb, 0, 1, 2)
	for _, n := range []struct {
		brought uint64
		lived   time.Duration
	}{{40 * kb, time.Second}, {75 * kb, time.Minute}, {300 * kb, time.Second}} {
		if e.noteShort("net", chains[0], n.brought, n.lived, now) {
			t.Errorf("%d KB in %v is taken for stopped soon after it was taken", n.brought/kb, n.lived)
		}
	}
	is(64*kb, 0, 1, 2)
	// Of another profile, to the CDN: so will this one's be.
	if !e.noteShort("net", cdn("b.example"), 75*kb, time.Second, now) {
		t.Error("75 KB in a second was not noted")
	}
	is(128*kb, 1, 0, 2)
	e.noteShort("net", chains[0], 105*kb, time.Second, now)
	is(128*kb, 1, 0, 2)
	e.noteShort("net", chains[0], 130*kb, time.Second, now)
	is(256*kb, 1, 0, 2)
	if got := e.proofSize("another", now); got != 64*kb {
		t.Errorf("on another network: %d KB", got/kb)
	}

	// Kept between runs, and for so long.
	raw, err := json.Marshal(copyTallies(e.freshTallies.nets))
	if err != nil {
		t.Fatal(err)
	}
	e = &Engine{log: slog.New(slog.DiscardHandler), cfg: Config{Memory: &freshKept{raw: raw}}}
	is(256*kb, 1, 0, 2)
	was := now
	now = now.Add(shortFor)
	is(64*kb, 0, 1, 2)
	now = was

	// One to the CDN that brought more than any is filled with.
	e.noteLong("net", chains, ssh, transport.ProofMost)
	is(256*kb, 1, 0, 2)
	e.noteLong("net", chains, xhttp, transport.ProofMost)
	is(64*kb, 0, 1, 2)
}

type freshKept struct {
	memoryOf
	raw json.RawMessage
}

func (f *freshKept) RememberFresh(raw json.RawMessage) error { f.raw = raw; return nil }
func (f *freshKept) RecallFresh() json.RawMessage            { return f.raw }
