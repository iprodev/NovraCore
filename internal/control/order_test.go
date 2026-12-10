// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/testpeer"
)

// The way that connected on a network goes first there, until the user
// puts the ways in another order: then that order does.
func TestAnOrderTheUserSetsIsTried(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := start(t)
	c := s.client(t)
	p := testpeer.ExitsProfile("warp", "a", "b", "c")
	if err := s.store.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	connect := func() string {
		t.Helper()
		if err := c.Call(ctx, MethodConnect, ConnectParams{Profile: "warp"}, nil); err != nil {
			t.Fatal(err)
		}
		for {
			status, err := c.Status(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if status.State == engine.StateConnected {
				chain := status.Chain
				if err := c.Call(ctx, MethodDisconnect, nil, nil); err != nil {
					t.Fatal(err)
				}
				return chain
			}
			if status.State == engine.StateFailed {
				t.Fatalf("failed: %s", status.Error)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	s.exits.Break("a", true)
	s.exits.Break("b", true)
	if got := connect(); got != "fake-c > direct" {
		t.Fatalf("with a and b broken: %s", got)
	}
	s.exits.Break("a", false)
	s.exits.Break("b", false)
	if got := connect(); got != "fake-c > direct" {
		t.Fatalf("the way that connected is not tried first: %s", got)
	}

	// b first, as the app puts it: read whole, written back reordered.
	var whole map[string]any
	if err := c.Call(ctx, MethodProfilesGet, IDParams{ID: "warp"}, &whole); err != nil {
		t.Fatal(err)
	}
	chains := whole["chains"].([]any)
	chains[0], chains[1] = chains[1], chains[0]
	if err := c.Call(ctx, MethodProfilesPut, map[string]any{"profile": whole, "replace": true}, nil); err != nil {
		t.Fatal(err)
	}
	if got := connect(); got != "fake-b > direct" {
		t.Errorf("after the user put b first: %s", got)
	}
	// And what connects is remembered again from there.
	if got := connect(); got != "fake-b > direct" {
		t.Errorf("the time after: %s", got)
	}
}
