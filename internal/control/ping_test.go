// SPDX-License-Identifier: AGPL-3.0-or-later

package control

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/testpeer"
)

// The ways screen times the ways it has on, saved or not: only those
// named are timed, a way that is off among them too; naming them is for
// one profile's ways.
func TestPingTheWaysAScreenNames(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer page.Close()
	s := start(t)
	s.exits.Forward("ping.test:80", page.Listener.Addr().String())
	c := s.client(t)
	p := testpeer.ExitsProfile("three", "a", "b", "c")
	p.Chains[2].Off = true
	if err := s.store.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	s.exits.Break("b", true)

	var got []engine.PingResult
	if err := c.Call(ctx, MethodProfilesPing, PingParams{IDs: []string{"three"}, URL: "http://ping.test/", Ways: true, Only: []int{1, 2}}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got[0].Ways) != 2 {
		t.Fatalf("timed: %+v", got)
	}
	ways := got[0].Ways
	if ways[0].Way != 1 || ways[0].MS != 0 || ways[0].Reason == "" {
		t.Errorf("the broken way: %+v", ways[0])
	}
	if ways[1].Way != 2 || ways[1].MS <= 0 {
		t.Errorf("the way off, named: %+v", ways[1])
	}
	if got[0].Way == nil || *got[0].Way != 2 {
		t.Errorf("the soonest: %+v", got[0])
	}

	// Without naming them, the ways that are on.
	if err := c.Call(ctx, MethodProfilesPing, PingParams{IDs: []string{"three"}, URL: "http://ping.test/", Ways: true}, &got); err != nil {
		t.Fatal(err)
	}
	if len(got[0].Ways) != 2 || got[0].Ways[0].Way != 0 || got[0].Ways[1].Way != 1 {
		t.Errorf("the ways on: %+v", got[0].Ways)
	}

	// Naming ways is for one profile's ways, and only ways it has.
	for _, bad := range []PingParams{
		{IDs: []string{"three"}, Only: []int{0}},
		{Ways: true, Only: []int{0}},
		{IDs: []string{"three"}, Ways: true, Only: []int{3}},
	} {
		if err := c.Call(ctx, MethodProfilesPing, bad, nil); err == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
}
