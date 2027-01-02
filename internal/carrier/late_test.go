// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"errors"
	"net"
	"testing"
	"time"
)

// A query is made once the budget lets one go, and not before; one for which there is nothing to
// say by then does not go, and costs nothing of the budget.
func TestAQueryIsMadeOnceOneMayGo(t *testing.T) {
	r := newFakeResolver(t, time.Millisecond)
	p := newPool([]Endpoint{r.addr()}, poolConfig{fanout: 1, timeout: 300 * time.Millisecond, rate: 10, twins: TwinsOff, log: discardLogger()})
	defer p.Close()
	nothing := func() ([]byte, error) { return nil, nil }
	began := time.Now()
	for range 500 {
		if went, err := p.WriteLate(nothing); went || err != nil {
			t.Fatalf("a query with nothing to say: went %v, %v", went, err)
		}
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("500 queries that did not go took %v", took)
	}
	made, last := 0, time.Now()
	msg, _ := query(t)
	for range 10 * bucket { // what may go at once
		if went, err := p.WriteLate(func() ([]byte, error) { made++; return msg, nil }); !went || err != nil {
			t.Fatalf("query %d of the budget: went %v, %v", made, went, err)
		}
	}
	if took := time.Since(last); took > 80*time.Millisecond || made != 10*bucket {
		t.Errorf("%d queries that the budget lets go at once took %v", made, took)
	}
	asked := time.Now()
	went, err := p.WriteLate(func() ([]byte, error) {
		if waited := time.Since(asked); waited < 50*time.Millisecond {
			t.Errorf("made after %v, with no room for it yet", waited)
		}
		return msg, nil
	})
	if !went || err != nil {
		t.Errorf("went %v, %v", went, err)
	}
	wrong := errors.New("cannot be made")
	if went, err := p.WriteLate(func() ([]byte, error) { return nil, wrong }); went || !errors.Is(err, wrong) {
		t.Errorf("one that cannot be made: went %v, %v", went, err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := r.seen.Load(); n != int64(10*bucket+1) {
		t.Errorf("%d queries came, %d went", n, 10*bucket+1)
	}
	p.Close()
	if went, err := p.WriteLate(nothing); went || !errors.Is(err, net.ErrClosed) {
		t.Errorf("once closed: went %v, %v", went, err)
	}
}

// Two resolvers that answer about as soon are asked about as often; one that takes many times as
// long is asked little.
func TestResolversThatAreAlikeAreAskedAlike(t *testing.T) {
	for _, tc := range []struct {
		one, other  time.Duration
		least, most float64 // of what the other is asked
	}{{20 * time.Millisecond, 26 * time.Millisecond, 0.3, 0.6}, {5 * time.Millisecond, 150 * time.Millisecond, 0, 0.25}} {
		a, b := newFakeResolver(t, tc.one), newFakeResolver(t, tc.other)
		p := testPoolTwins([]Endpoint{a.addr(), b.addr()}, 1, TwinsOff)
		const n = 400
		for range n {
			msg, _ := query(t)
			p.WriteTo(msg, nil)
			time.Sleep(10 * time.Millisecond)
		}
		if share := float64(b.seen.Load()) / n; share < tc.least || share > tc.most {
			t.Errorf("of two that answer in %v and %v the second had %.2f of the queries, not %.2f to %.2f", tc.one, tc.other, share, tc.least, tc.most)
		}
		p.Close()
	}
}
