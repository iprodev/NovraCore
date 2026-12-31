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

// Who answered is told by the steps, by what is noted of it, and by whoever is asked; of a try
// among several, to those as a whole too. That the name was found is no answer.
func TestAnswered(t *testing.T) {
	is := func(what string, of *Phases, want Whom) {
		t.Helper()
		if got := of.Answered(); got != want {
			t.Errorf("%s: %v answered, not %v", what, got, want)
		}
	}
	var none *Phases
	is("no steps are kept", none, Nobody)
	for _, step := range []string{Connect, Answer, Handshake, Device, Up} {
		p := New()
		Mark(With(t.Context(), p), Name)
		Mark(With(t.Context(), p), Decoy)
		is("the name alone", p, Nobody)
		p.Mark(step)
		is(step, p, Outside)
	}
	p := New()
	ctx := With(t.Context(), p)
	first, one := Branch(ctx)
	_, two := Branch(ctx)
	Heard(first, Inside)
	is("a resolver inside", one, Inside)
	is("beside it", two, Nobody)
	is("in all", p, Inside)
	who := Nobody
	Listen(first, func() (Whom, time.Time) { return who, time.Time{} })
	is("one that is asked, and says nothing yet", one, Inside)
	who = Outside
	is("and then", one, Outside)
	is("in all, then", p, Outside)
	Heard(first, Inside)
	is("a resolver inside again", p, Outside)
	Heard(context.Background(), Outside) // nowhere to note it: nothing happens
	Listen(context.Background(), func() (Whom, time.Time) { return Outside, time.Time{} })
	Moves(context.Background())
}

// For how long nobody answered: since the last that did, by what is noted or by who is asked.
func TestUnheard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := New()
		ctx, one := Branch(With(t.Context(), p))
		is := func(what string, want time.Duration) {
			t.Helper()
			if a, b := p.Unheard(), one.Unheard(); a != want || b != want {
				t.Errorf("%s: unheard for %v, and %v, not %v", what, a, b, want)
			}
		}
		time.Sleep(3 * time.Second)
		Mark(ctx, Name)
		is("nobody", 3*time.Second)
		Heard(ctx, Inside)
		time.Sleep(4 * time.Second)
		is("a resolver", 4*time.Second)
		var at time.Time
		Listen(ctx, func() (Whom, time.Time) { return Inside, at })
		is("one that cannot tell when", 4*time.Second)
		at = time.Now()
		time.Sleep(time.Second)
		is("another", time.Second)
	})
}

// A connection begun after another is something done.
func TestMoves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := New()
		ctx, one := Branch(With(t.Context(), p))
		time.Sleep(3 * time.Second)
		Moves(ctx)
		time.Sleep(time.Second)
		if a, b := p.Still(), one.Still(); a != time.Second || b != time.Second {
			t.Errorf("still for %v, and %v", a, b)
		}
	})
}
