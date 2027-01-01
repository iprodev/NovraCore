// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/transport"
)

// fares is what becomes of a connection: answered after so long, and made, or failed (err), after
// so long; 0 for never.
type fares struct {
	answered, over time.Duration
	err            error
}

// dials makes the connections that fare so, one after another, and notes them.
type dials struct {
	fares   []fares
	mu      sync.Mutex
	began   []time.Time
	behind  []string
	two     []bool
	again   []bool
	dropped []int
	ended   sync.WaitGroup
}

func (d *dials) dial(ctx context.Context, b beginning) (int, error) {
	d.mu.Lock()
	i := len(d.began)
	d.began, d.behind, d.two, d.again = append(d.began, time.Now()), append(d.behind, b.name), append(d.two, b.two), append(d.again, b.again)
	d.mu.Unlock()
	d.ended.Add(1)
	defer d.ended.Done()
	f := fares{}
	if i < len(d.fares) {
		f = d.fares[i]
	}
	var answered, over <-chan time.Time
	if f.answered > 0 {
		answered = time.After(f.answered)
	}
	if f.over > 0 {
		over = time.After(f.over)
	}
	for {
		select {
		case <-answered:
			b.answered()
		case <-over:
			return i + 1, f.err
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

func (d *dials) drop(i int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.dropped = append(d.dropped, i)
}

// A connection that has no answer gets another beside it, over two ports at once, and so on until
// one is made, which stays; the others are called off, and what is made of them is dropped.
func TestAConnectionThatIsNotAnsweredGetsAnotherBesideIt(t *testing.T) {
	refused, gaveUp := errors.New("refused"), errors.New("no answer")
	const ms = time.Millisecond
	plain, two := []beginning{{}}, []beginning{{name: "a"}, {name: "b"}}
	for name, tc := range map[string]struct {
		begins  []beginning
		fares   []fares
		made    int // which, from 1
		err     error
		took    time.Duration
		begun   int
		behind  []string
		dropped []int
		told    []string
		dead    bool
	}{
		"answered at once":  {begins: plain, fares: []fares{{answered: 100 * ms, over: 300 * ms}}, made: 1, took: 300 * ms, begun: 1},
		"the first is dead": {begins: plain, fares: []fares{{}, {answered: 100 * ms, over: 300 * ms}}, made: 2, took: besidesAfter + 300*ms, begun: 2, dead: true},
		"the first answers later than another is begun, and is made first": {begins: plain, fares: []fares{{answered: besidesAfter + 100*ms, over: besidesAfter + 200*ms}, {answered: 300 * ms, over: 600 * ms}},
			made: 1, took: besidesAfter + 200*ms, begun: 2},
		"one that is answered late is not given another for a while": {begins: plain, fares: []fares{{answered: 500 * ms, over: 2400 * ms}}, made: 1, took: 2400 * ms, begun: 1},
		"one that is answered, and then no more":                     {begins: plain, fares: []fares{{answered: 100 * ms}, {answered: 100 * ms, over: 300 * ms}}, made: 2, took: 100*ms + besidesAfter + 300*ms, begun: 2},
		"refused":                                                    {begins: plain, fares: []fares{{over: 50 * ms, err: refused}}, err: refused, took: 50 * ms, begun: 1},
		"answered and failed":                                        {begins: two, fares: []fares{{answered: 50 * ms, over: 100 * ms, err: refused}}, err: refused, took: 100 * ms, begun: 1, behind: []string{"a"}, told: []string{"a answered"}},
		"no answer to any":                                           {begins: plain, fares: []fares{{over: 3 * time.Second, err: gaveUp}}, err: gaveUp, took: 3 * time.Second, begun: 3},
		"each of two beginnings in turn": {begins: two, fares: []fares{{}, {}, {}, {answered: 100 * ms, over: 200 * ms}}, made: 4, took: 3*besidesAfter + 200*ms, begun: 4,
			behind: []string{"a", "b", "a", "b"}, told: []string{"a silent", "b made"}, dead: true},
		"the second of them": {begins: two, fares: []fares{{}, {answered: 100 * ms, over: 200 * ms}}, made: 2, took: besidesAfter + 200*ms, begun: 2, behind: []string{"a", "b"}, told: []string{"a silent", "b made"}},
		"the first of them fails at once": {begins: two, fares: []fares{{over: 20 * ms, err: refused}, {answered: 100 * ms, over: 200 * ms}}, made: 2, took: 220 * ms, begun: 2,
			behind: []string{"a", "b"}, told: []string{"a silent", "b made"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := &dials{fares: tc.fares}
			began := time.Now()
			made, by, tried, err := firstMade(t.Context(), tc.begins, d.dial, d.drop)
			took := time.Since(began)
			if made != tc.made || !errors.Is(err, tc.err) || err == nil && by != tc.made-1 {
				t.Errorf("made %d, by %d, %v; want %d, %v", made, by, err, tc.made, tc.err)
			}
			if took < tc.took-20*ms || took > tc.took+200*ms {
				t.Errorf("it took %v, want %v", took, tc.took)
			}
			if len(tried) != tc.begun {
				t.Errorf("%d were begun, want %d", len(tried), tc.begun)
			}
			var told []string
			list := transport.Firsts{Fared: func(name string, how transport.FirstFared, _ transport.Address) {
				told = append(told, name+" "+[]string{"silent", "answered", "made"}[how])
			}}
			for _, b := range tc.begins {
				if b.name != "" {
					list.List = append(list.List, firsts.Ready{Name: b.name})
				}
			}
			tell(list, tried, by, err == nil)
			if !slices.Equal(told, tc.told) {
				t.Errorf("told %q, want %q", told, tc.told)
			}
			if err == nil && silentBefore(tried, by) != tc.dead {
				t.Errorf("one like it was silent before: %v", !tc.dead)
			}
			d.ended.Wait()
			d.mu.Lock()
			defer d.mu.Unlock()
			if tc.behind != nil && !slices.Equal(d.behind, tc.behind) {
				t.Errorf("behind %q, want %q", d.behind, tc.behind)
			}
			for i := range d.two {
				if d.two[i] != (i > 0) || d.again[i] != (i >= len(tc.begins)) {
					t.Errorf("the %d. goes over two ports: %v; it is like one before: %v", i+1, d.two[i], d.again[i])
				}
			}
		})
	}
}

// What is made though another was already is closed.
func TestWhatIsMadeBesidesIsDropped(t *testing.T) {
	d := &dials{}
	late := make(chan struct{})
	made, _, _, err := firstMade(t.Context(), []beginning{{}}, func(ctx context.Context, b beginning) (int, error) {
		if !b.two {
			<-late // it does not heed that it is called off
			return 1, nil
		}
		return 2, nil
	}, d.drop)
	if made != 2 || err != nil {
		t.Fatal(made, err)
	}
	close(late)
	for end := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		d.mu.Lock()
		dropped := slices.Clone(d.dropped)
		d.mu.Unlock()
		if slices.Equal(dropped, []int{1}) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("dropped %d", dropped)
		}
	}
	// And one that is called off from without ends at once.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, _, _, err := firstMade(ctx, []beginning{{}}, d.dial, d.drop); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > time.Second {
		t.Errorf("%v after %v", err, time.Since(began))
	}
}
