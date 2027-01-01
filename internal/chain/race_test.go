// SPDX-License-Identifier: AGPL-3.0-or-later

package chain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// stand is the one stage of a chain an attempt of a test builds; it says
// when it is closed.
type stand struct {
	once   sync.Once
	closed chan struct{}
}

func (s *stand) Name() string                       { return "stand" }
func (s *stand) Capabilities() transport.Capability { return transport.CapStream }
func (s *stand) Close() error                       { s.once.Do(func() { close(s.closed) }); return nil }

func (s *stand) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

// field is where a test's race is run. Each attempt waits to be told how
// it goes (end), or to be called off.
type field struct {
	t     *testing.T
	holds [][]string
	turn  func(i int) Turn

	mu        sync.Mutex
	began     time.Time
	at        map[int]time.Duration // when each attempt started
	starts    chan int
	end       map[int]chan error // nil: it connects
	late      map[int]bool       // builds its chain though it was called off
	called    map[int]bool       // was called off
	built     map[int]*stand
	holding   map[string]int
	together  map[string]int // the most attempts that held a name at once
	attempted []int
}

func newField(t *testing.T, n int) *field {
	f := &field{
		t: t, began: time.Now(), at: map[int]time.Duration{}, starts: make(chan int, 64),
		end: map[int]chan error{}, late: map[int]bool{}, called: map[int]bool{}, built: map[int]*stand{},
		holding: map[string]int{}, together: map[string]int{},
	}
	for i := range n {
		f.end[i] = make(chan error, 1)
	}
	return f
}

func (f *field) try(ctx context.Context, i int) (*Chain, error) {
	f.mu.Lock()
	f.at[i] = time.Since(f.began)
	f.attempted = append(f.attempted, i)
	var names []string
	if i < len(f.holds) {
		names = f.holds[i]
	}
	for _, name := range names {
		f.holding[name]++
		f.together[name] = max(f.together[name], f.holding[name])
	}
	f.mu.Unlock()
	f.starts <- i
	defer func() {
		f.mu.Lock()
		for _, name := range names {
			f.holding[name]--
		}
		f.mu.Unlock()
	}()

	build := func() *Chain {
		s := &stand{closed: make(chan struct{})}
		f.mu.Lock()
		f.built[i] = s
		f.mu.Unlock()
		return &Chain{stages: []transport.Stage{s}}
	}
	select {
	case err := <-f.end[i]:
		if err != nil {
			return nil, err
		}
		return build(), nil
	case <-ctx.Done():
		f.mu.Lock()
		f.called[i] = true
		late := f.late[i]
		f.mu.Unlock()
		if late {
			return build(), nil
		}
		return nil, ctx.Err()
	}
}

// started waits for the next attempt to start, and returns which it is.
func (f *field) started() int {
	f.t.Helper()
	select {
	case i := <-f.starts:
		return i
	case <-time.After(10 * time.Second):
		f.t.Fatal("no attempt started")
		return -1
	}
}

// nothingStarts sees that no attempt starts for a while.
func (f *field) nothingStarts(within time.Duration) {
	f.t.Helper()
	select {
	case i := <-f.starts:
		f.t.Fatalf("chain %d started", i)
	case <-time.After(within):
	}
}

// when says how long after the race began attempt i started.
func (f *field) when(i int) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.at[i]
}

func (f *field) wasCalledOff(i int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.called[i]
}

func (f *field) chainOf(i int) *stand {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.built[i]
}

// race runs Race in the background, and gives its result when it ends.
func (f *field) race(ctx context.Context, order []int, after time.Duration) <-chan Result {
	out := make(chan Result, 1)
	go func() { out <- Race(ctx, order, f.holds, f.turn, after, f.try) }()
	return out
}

func outcome(t *testing.T, results <-chan Result) Result {
	t.Helper()
	select {
	case r := <-results:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("the race did not end")
		return Result{}
	}
}

func over(t *testing.T, r Result) {
	t.Helper()
	select {
	case <-r.Done:
	case <-time.After(10 * time.Second):
		t.Fatal("the race is not over")
	}
}

func indexes(failures []Failure) []int {
	out := []int{}
	for _, f := range failures {
		out = append(out, f.Index)
	}
	return out
}

// One at a time while each fails at once; the first that connects is the
// one kept, and the chains after it are not tried.
func TestRaceKeepsTheFirstThatConnects(t *testing.T) {
	f := newField(t, 3)
	f.end[0] <- errors.New("blocked")
	f.end[1] <- nil
	r := outcome(t, f.race(context.Background(), []int{0, 1, 2}, time.Hour))
	if r.Index != 1 || r.Chain == nil || !reflect.DeepEqual(indexes(r.Failures), []int{0}) || r.Failures[0].Err.Error() != "blocked" {
		t.Fatalf("the race came to %d, %v", r.Index, r.Failures)
	}
	over(t, r)
	if !reflect.DeepEqual(f.attempted, []int{0, 1}) {
		t.Errorf("tried %v", f.attempted)
	}
	if f.chainOf(1).isClosed() {
		t.Error("the chain that won was closed")
	}
}

// A chain that takes long has the next one started beside it after its
// head start, and no sooner; when that one connects, the first is called
// off, and that is not a failure.
func TestRaceStartsTheNextBesideOneThatTakesLong(t *testing.T) {
	const after = 60 * time.Millisecond
	f := newField(t, 3)
	results := f.race(context.Background(), []int{0, 1, 2}, after)
	if i := f.started(); i != 0 {
		t.Fatalf("chain %d started first", i)
	}
	if i := f.started(); i != 1 || f.when(1)-f.when(0) < after {
		t.Fatalf("chain %d started %v after the first", i, f.when(1)-f.when(0))
	}
	f.end[1] <- nil
	r := outcome(t, results)
	if r.Index != 1 || len(r.Failures) != 0 {
		t.Fatalf("the race came to %d, %v", r.Index, r.Failures)
	}
	over(t, r)
	if !f.wasCalledOff(0) {
		t.Error("the chain that lost was not called off")
	}
	f.nothingStarts(2 * after)
}

// A failure starts the next chain at once, head start or not; the head
// start of the next is counted from when it starts.
func TestRaceAFailureStartsTheNextAtOnce(t *testing.T) {
	const after = 500 * time.Millisecond
	f := newField(t, 3)
	results := f.race(context.Background(), []int{0, 1, 2}, after)
	f.started()
	f.end[0] <- errors.New("refused")
	f.started()
	if gap := f.when(1) - f.when(0); gap >= after {
		t.Errorf("after a failure the next started only %v later", gap)
	}
	if i := f.started(); i != 2 || f.when(2)-f.when(1) < after {
		t.Errorf("chain %d started %v after the one before", i, f.when(2)-f.when(1))
	}
	f.end[2] <- nil
	r := outcome(t, results)
	if r.Index != 2 || !reflect.DeepEqual(indexes(r.Failures), []int{0}) {
		t.Fatalf("the race came to %d, %v", r.Index, r.Failures)
	}
	over(t, r)
	if !f.wasCalledOff(1) {
		t.Error("chain 1 was not called off")
	}
}

// An attempt that fails just as the next is to be started by the time has another started
// beside that one, as where it fails a moment after: when those that follow have their turn
// is no matter of which came first.
func TestRaceAFailureAsTheNextIsDue(t *testing.T) {
	const after = time.Second
	for _, early := range []time.Duration{20 * time.Millisecond, -20 * time.Millisecond} {
		f := newField(t, 4)
		results := f.race(context.Background(), []int{0, 1, 2, 3}, after)
		f.started()
		time.Sleep(time.Until(f.began.Add(f.when(0) + after - early)))
		f.end[0] <- errors.New("timed out")
		f.started()
		f.started()
		if first, second := f.when(1)-f.when(0), f.when(2)-f.when(0); first > after+after/10 || second > after+after/10 {
			t.Errorf("failing %v before the next was due, the two were started after %v and %v", early, first, second)
		}
		if f.started(); f.when(3)-f.when(0) < 2*after-after/10 {
			t.Errorf("the one after them was started after %v", f.when(3)-f.when(0))
		}
		f.end[3] <- nil
		over(t, outcome(t, results))
	}
}

// What an attempt that lost builds after all is closed, and the race is
// over only once it has been.
func TestRaceClosesWhatTheLosersBuild(t *testing.T) {
	f := newField(t, 2)
	f.late[0] = true
	results := f.race(context.Background(), []int{0, 1}, 20*time.Millisecond)
	f.started()
	f.started()
	f.end[1] <- nil
	r := outcome(t, results)
	over(t, r)
	if r.Index != 1 || f.chainOf(0) == nil || !f.chainOf(0).isClosed() || f.chainOf(1).isClosed() {
		t.Errorf("the race came to %d; what the loser built is closed: %v", r.Index, f.chainOf(0) != nil && f.chainOf(0).isClosed())
	}
}

// Two chains that hold a name in common are never tried together: the
// next chain that holds nothing in use is started in the place of the one
// that waits, and that one starts the moment the attempt in its way ends.
func TestRaceNeverTriesTogetherWhatHoldsTheSame(t *testing.T) {
	const after = 40 * time.Millisecond
	f := newField(t, 5)
	f.holds = [][]string{{"device"}, {"device"}, nil, {"key", "device"}, {"key"}}
	results := f.race(context.Background(), []int{0, 1, 2, 3, 4}, after)
	if i := f.started(); i != 0 {
		t.Fatalf("chain %d started first", i)
	}
	// 1 and 3 hold what 0 holds: 2 starts beside it, and then 4.
	if i := f.started(); i != 2 {
		t.Fatalf("chain %d started second", i)
	}
	if i := f.started(); i != 4 {
		t.Fatalf("chain %d started third", i)
	}
	f.nothingStarts(3 * after)
	// 0 fails: 1 may start now, and does, at once; 3 still waits for it.
	f.end[0] <- errors.New("no handshake")
	if i := f.started(); i != 1 {
		t.Fatalf("chain %d started when the first failed", i)
	}
	f.end[4] <- errors.New("refused")
	f.nothingStarts(3 * after)
	f.end[1] <- errors.New("no handshake")
	if i := f.started(); i != 3 {
		t.Fatalf("chain %d started last", i)
	}
	f.end[3] <- nil
	r := outcome(t, results)
	over(t, r)
	if r.Index != 3 || !reflect.DeepEqual(indexes(r.Failures), []int{0, 1, 4}) {
		t.Errorf("the race came to %d, %v", r.Index, r.Failures)
	}
	if !f.wasCalledOff(2) {
		t.Error("chain 2 was not called off")
	}
	if f.together["device"] != 1 || f.together["key"] != 1 {
		t.Errorf("held together: %v", f.together)
	}
}

// With no head start, chains are tried one at a time.
func TestRaceOneAtATime(t *testing.T) {
	f := newField(t, 2)
	results := f.race(context.Background(), []int{0, 1}, 0)
	f.started()
	f.nothingStarts(150 * time.Millisecond)
	f.end[0] <- errors.New("blocked")
	f.started()
	f.end[1] <- nil
	if r := outcome(t, results); r.Index != 1 {
		t.Errorf("the race came to %d", r.Index)
	}
}

// When every chain fails the failures come in the order the race was
// given the chains, whenever each failed; so do the chains of a profile in
// another order, as the one that connected last is tried first.
func TestRaceInWhichEveryChainFails(t *testing.T) {
	f := newField(t, 3)
	results := f.race(context.Background(), []int{2, 0, 1}, 10*time.Millisecond)
	for range 3 {
		f.started()
	}
	for _, i := range []int{1, 0, 2} {
		f.end[i] <- fmt.Errorf("chain %d is blocked", i)
	}
	r := outcome(t, results)
	if r.Index != -1 || r.Chain != nil || !reflect.DeepEqual(indexes(r.Failures), []int{2, 0, 1}) || r.Failures[0].Err.Error() != "chain 2 is blocked" {
		t.Errorf("the race came to %d, %v", r.Index, r.Failures)
	}
	over(t, r)
	if f.attempted[0] != 2 {
		t.Errorf("tried %v", f.attempted)
	}

	// Nothing to try is a race nothing wins.
	if r := Race(context.Background(), nil, nil, nil, time.Second, f.try); r.Index != -1 || len(r.Failures) != 0 {
		t.Errorf("a race of nothing came to %d, %v", r.Index, r.Failures)
	} else {
		over(t, r)
	}
}

// A race that is called off ends at once, with no chain; what is built
// after all is closed.
func TestRaceCalledOff(t *testing.T) {
	f := newField(t, 3)
	f.late[1] = true
	ctx, cancel := context.WithCancel(context.Background())
	results := f.race(ctx, []int{0, 1, 2}, 10*time.Millisecond)
	f.started()
	f.started()
	f.end[2] <- errors.New("blocked")
	if i := f.started(); i != 2 {
		t.Fatalf("chain %d started", i)
	}
	cancel()
	r := outcome(t, results)
	over(t, r)
	if r.Index != -1 || r.Chain != nil || !f.wasCalledOff(0) || !f.wasCalledOff(1) || !f.chainOf(1).isClosed() {
		t.Errorf("called off, the race came to %d", r.Index)
	}
}

// What a try returns against its word: a chain and an error is a failure,
// and the chain is closed; nothing and no error is a failure.
func TestRaceTakesNoNonsense(t *testing.T) {
	built := &stand{closed: make(chan struct{})}
	r := Race(context.Background(), []int{0, 1}, nil, nil, time.Hour, func(_ context.Context, i int) (*Chain, error) {
		if i == 0 {
			return &Chain{stages: []transport.Stage{built}}, errors.New("half built")
		}
		return nil, nil
	})
	over(t, r)
	if r.Index != -1 || len(r.Failures) != 2 || r.Failures[1].Err.Error() != "chain: nothing was built" || !built.isClosed() {
		t.Errorf("the race came to %d, %v", r.Index, r.Failures)
	}
}

// What a chain holds is what its stages say, top to bottom; a stage that
// is not known holds nothing.
func TestHolds(t *testing.T) {
	fs := &fakes{}
	r := fs.registry(t)
	holding := func(name string) transport.Spec {
		s := fs.spec(transport.KindExit, name, transport.CapStream, transport.CapStream)
		s.Holds = func(options json.RawMessage) []string { return []string{name + " " + string(options)} }
		return s
	}
	for _, s := range []transport.Spec{holding("top"), holding("middle")} {
		if err := r.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	c := fullChain()
	c.Exit = config.Stage{Type: "top", Options: []byte(`1`)}
	c.Via = []config.Stage{{Type: "middle", Options: []byte(`2`)}, {Type: "e"}}
	if got := Holds(r, c); !reflect.DeepEqual(got, []string{"top 1", "middle 2"}) {
		t.Errorf("held %q", got)
	}
	c.Exit.Type = "unknown"
	if got := Holds(r, c); !reflect.DeepEqual(got, []string{"middle 2"}) {
		t.Errorf("held %q", got)
	}
	if got := Holds(r, fullChain()); len(got) != 0 {
		t.Errorf("held %q", got)
	}
}

// A chain that is not in turn yet is passed over, and started as soon as it is, or
// once nothing else is left to try.
func TestAChainThatIsNotInTurnWaits(t *testing.T) {
	var ready atomic.Bool
	var mu sync.Mutex
	var order []int
	began := time.Now()
	r := Race(context.Background(), []int{0, 1, 2}, nil, unless(func(i int) bool { return i == 1 && !ready.Load() }, NotYet), 20*time.Millisecond, func(ctx context.Context, i int) (*Chain, error) {
		mu.Lock()
		order = append(order, i)
		mu.Unlock()
		if i == 1 {
			return &Chain{}, nil
		}
		if i == 2 {
			time.AfterFunc(100*time.Millisecond, func() { ready.Store(true) })
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if took := time.Since(began); r.Index != 1 || !reflect.DeepEqual(order, []int{0, 2, 1}) || took < 100*time.Millisecond || took > time.Second {
		t.Errorf("chain %d after %v, started %v", r.Index, took, order)
	}
	<-r.Done

	order = nil
	r = Race(context.Background(), []int{0, 1}, nil, unless(func(i int) bool { return i == 0 }, NotYet), time.Hour, func(_ context.Context, i int) (*Chain, error) {
		order = append(order, i)
		if i == 1 {
			return nil, errors.New("no")
		}
		return &Chain{}, nil
	})
	if r.Index != 0 || !reflect.DeepEqual(order, []int{1, 0}) {
		t.Errorf("chain %d, started %v: one that is never in turn is not the last", r.Index, order)
	}
}

// The next is begun sooner from when that is told, counted from the one before too; and not
// later than before.
func TestRaceAtAnotherPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		began := time.Now()
		race := func(pace Pace) (at []time.Duration) {
			var mu sync.Mutex
			ctx, stop := context.WithTimeout(t.Context(), 9500*time.Millisecond)
			defer stop()
			began = time.Now()
			r := RaceAt(ctx, []int{0, 1, 2, 3, 4, 5, 6, 7}, nil, nil, pace, func(ctx context.Context, i int) (*Chain, error) {
				mu.Lock()
				at = append(at, time.Since(began))
				mu.Unlock()
				<-ctx.Done()
				return nil, ctx.Err()
			})
			<-r.Done
			return at
		}
		told := func(after time.Duration) <-chan struct{} {
			c := make(chan struct{})
			time.AfterFunc(after, func() { close(c) })
			return c
		}
		const s = time.Second
		for _, tc := range []struct {
			sooner, from time.Duration // none, where from is zero
			want         []time.Duration
		}{
			{0, 0, []time.Duration{0, 3 * s, 6 * s, 9 * s}},
			{s, 3500 * time.Millisecond, []time.Duration{0, 3 * s, 4 * s, 5 * s, 6 * s, 7 * s, 8 * s, 9 * s}},
			{s, 5 * s, []time.Duration{0, 3 * s, 5 * s, 6 * s, 7 * s, 8 * s, 9 * s}},
			{5 * s, s, []time.Duration{0, 3 * s, 6 * s, 9 * s}},
		} {
			pace := Pace{After: 3 * s, Sooner: tc.sooner}
			if tc.from > 0 {
				pace.From = told(tc.from)
			}
			if got := race(pace); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%v sooner from %v on: begun at %v, want %v", tc.sooner, tc.from, got, tc.want)
			}
		}
	})
}

// One that is not to be tried is not, where nothing else is left either; but one that was
// not to be and is again, once another failed, has its turn.
func TestAChainThatIsNotToBeTried(t *testing.T) {
	var order []int
	fails := func(_ context.Context, i int) (*Chain, error) {
		order = append(order, i)
		return nil, errors.New("no")
	}
	r := Race(context.Background(), []int{0, 1, 2}, nil, unless(func(i int) bool { return i != 1 }, Never), time.Hour, fails)
	<-r.Done
	if r.Index != -1 || !reflect.DeepEqual(order, []int{1}) || len(r.Failures) != 1 || r.Failures[0].Index != 1 {
		t.Errorf("chain %d, started %v, failures %v", r.Index, order, r.Failures)
	}
	order = nil
	r = Race(context.Background(), []int{0, 1}, nil, unless(func(i int) bool { return i == 0 && len(order) == 0 }, Never), 0, fails)
	<-r.Done
	if !reflect.DeepEqual(order, []int{1, 0}) {
		t.Errorf("started %v", order)
	}
}

// unless is each chain's turn: one that is asks for has the other, and the others
// theirs.
func unless(is func(i int) bool, other Turn) func(i int) Turn {
	return func(i int) Turn {
		if is(i) {
			return other
		}
		return InTurn
	}
}

// Chains that are behind the others are started after them, as they come, and
// ahead of one that is not in turn; one that comes to be behind them once
// others failed, too.
func TestChainsBehindTheOthers(t *testing.T) {
	var mu sync.Mutex
	var order []int
	failed := map[int]bool{}
	turn := func(i int) Turn {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case i == 1 && failed[0], i == 4:
			return Behind
		case i == 2:
			return NotYet
		}
		return InTurn
	}
	r := Race(context.Background(), []int{0, 1, 2, 3, 4, 5}, nil, turn, time.Hour, func(_ context.Context, i int) (*Chain, error) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, i)
		failed[i] = true
		return nil, errors.New("no")
	})
	if r.Index != -1 || !reflect.DeepEqual(order, []int{0, 3, 5, 1, 4, 2}) {
		t.Errorf("started %v", order)
	}
}
