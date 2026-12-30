// SPDX-License-Identifier: AGPL-3.0-or-later

package phase

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestFirstMarkIsKept(t *testing.T) {
	p := New()
	ctx := With(context.Background(), p)
	Mark(ctx, Connect)
	time.Sleep(20 * time.Millisecond)
	Mark(ctx, Handshake)
	Mark(ctx, Connect) // a second connection: the first is kept
	got := p.Milliseconds()
	if len(got) != 2 || got[Connect] < 1 || got[Handshake] < 20 || got[Connect] >= got[Handshake] {
		t.Errorf("got %v", got)
	}
	// Nowhere to mark: nothing happens.
	Mark(context.Background(), Up)
	Mark(nil, Up) //nolint:staticcheck // a nil context is allowed
	var none *Phases
	none.Mark(Up)
	if none.Milliseconds() != nil || New().Milliseconds() != nil {
		t.Error("steps with none done")
	}
}

// For how long nothing was done: a step done again counts, one done by any of several tries that
// are under way at once, and that one of those begins.
func TestStill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := New()
		ctx := With(t.Context(), p)
		is := func(what string, of *Phases, want time.Duration) {
			t.Helper()
			if got := of.Still(); got != want {
				t.Errorf("%s: still for %v, not %v", what, got, want)
			}
		}
		time.Sleep(3 * time.Second)
		is("nothing done", p, 3*time.Second)
		Mark(ctx, Connect)
		is("a step", p, 0)
		time.Sleep(time.Second)
		first, one := Branch(ctx)
		is("a try begun", p, 0)
		time.Sleep(time.Second)
		_, two := Branch(ctx)
		time.Sleep(time.Second)
		is("another a second ago", p, time.Second)
		is("of its own", two, time.Second)
		is("the first", one, 2*time.Second)
		Mark(first, Connect)
		is("a step done before, by one of them", p, 0)
		is("that one", one, 0)
		is("the other", two, time.Second)
		var none *Phases
		is("none", none, 0)
	})
}
