// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/testpeer"
)

// A chain that does not end being closed holds up nobody: another connects in
// its place, the engine disconnects within 3 s of being told to, and connects
// again.
func TestNothingWaitsForAChainToClose(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	for _, name := range []string{"a", "b"} {
		w.Stick(name, true)
		t.Cleanup(func() { w.Stick(name, false) })
	}
	if err := e.Connect(ctx, profileOf("a", "b"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Chain != "fake-a > direct" {
		t.Fatalf("connected over %s", s.Chain)
	}
	w.Silence("a", true)
	began := time.Now()
	for e.Status().Chain != "fake-b > direct" {
		if time.Since(began) > 5*time.Second {
			t.Fatalf("not connected over the other within 5 s: %+v", e.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Logf("connected over the other %v after the first stopped", time.Since(began).Round(time.Millisecond))

	disconnected := func() {
		t.Helper()
		began := time.Now()
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if err := e.Disconnect(dctx); err != nil || time.Since(began) > 3*time.Second {
			t.Fatalf("disconnected in %v, %v", time.Since(began).Round(time.Millisecond), err)
		}
	}
	disconnected()
	w.Silence("a", false)
	if err := e.Connect(ctx, profileOf("a", "b"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	disconnected()
}

// Nor does an attempt that connected, carried nothing, and does not end being
// closed hold up the rounds that come after it.
func TestTheNextRoundDoesNotWaitForAChainToClose(t *testing.T) {
	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.raceAfter = 20 * time.Millisecond
	w.Stick("a", true)
	t.Cleanup(func() { w.Stick("a", false) })
	w.Silence("a", true)
	w.Break("b", true)
	if err := e.Connect(context.Background(), profileOf("a", "b"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond) // a round is over
	w.Break("b", false)
	if s := await(t, e, StateConnected); s.Chain != "fake-b > direct" {
		t.Fatalf("connected over %s", s.Chain)
	}
}
