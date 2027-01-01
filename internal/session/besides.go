// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// On some networks many a flow over UDP is dead from its beginning: a connection whose packets go
// on one of those is never answered, and another that is begun beside it, from another socket, is
// answered at once (package udpway). QUIC waits ten seconds for its first answer; so one that has
// none for besidesAfter gets another beside it, and so on, until one is made.
const (
	besidesAfter = 1200 * time.Millisecond
	// besidesFor is for how long another is begun: as long as the first is waited for, without
	// the time the last of them is to have.
	besidesFor = 10*time.Second - besidesAfter
)

// attempt is one of them.
type attempt struct {
	of       int // which of the beginnings it is behind
	began    time.Time
	answered atomic.Bool
	over     bool
}

// silent reports whether no answer came to it, in as long as one is waited for.
func (a *attempt) silent(now time.Time) bool {
	return !a.answered.Load() && now.Sub(a.began) >= besidesAfter
}

// firstMade has dial make a connection behind each of begins, one after another and then from the
// first on again, until one is made, which is the one that stays: another beside those there are
// where none was answered for besidesAfter since the last began, or the one that was is not made in as
// long, or in four times as long as its answer took. What is made besides is dropped. It fails as
// the one does that was answered, or, where none was, as the oldest. tried are all there were.
func firstMade[T any](ctx context.Context, begins []beginning, dial func(context.Context, beginning) (T, error), drop func(T)) (made T, by int, tried []*attempt, err error) {
	type result struct {
		of   int
		made T
		err  error
	}
	all, cancel := context.WithCancel(ctx)
	var none T
	var (
		results = make(chan result)
		heard   = make(chan time.Duration, 1)
		running = 0
	)
	// Those that are still on their way are not waited for.
	defer func() {
		cancel()
		if running > 0 {
			go func() {
				for range running {
					if r := <-results; r.err == nil {
						drop(r.made)
					}
				}
			}()
		}
	}()
	begin := func() {
		i := len(tried)
		a := &attempt{of: i % len(begins), began: time.Now()}
		b := begins[a.of]
		b.two, b.again = i > 0, i >= len(begins)
		b.answered = sync.OnceFunc(func() {
			a.answered.Store(true)
			select {
			case heard <- time.Since(a.began):
			default: // another was just now
			}
		})
		tried = append(tried, a)
		running++
		go func() {
			made, err := dial(all, b)
			results <- result{i, made, err}
		}()
	}
	begin()
	next := time.NewTimer(besidesAfter)
	defer next.Stop()
	for {
		select {
		case r := <-results:
			running--
			a := tried[r.of]
			a.over = true
			switch {
			case r.err == nil:
				return r.made, r.of, tried, nil
			case ctx.Err() != nil:
				return none, 0, tried, ctx.Err()
			case a.answered.Load():
				return none, r.of, tried, r.err // it got through: what failed is another matter
			case len(tried) < len(begins):
				begin()
				next.Reset(besidesAfter)
			case running == 0 || oldest(tried) > r.of:
				return none, r.of, tried, r.err
			}
		case took := <-heard:
			next.Reset(max(besidesAfter, 4*took))
		case <-next.C:
			if time.Since(tried[0].began) < besidesFor {
				begin()
				next.Reset(besidesAfter)
			}
		case <-ctx.Done():
			return none, 0, tried, ctx.Err()
		}
	}
}

// oldest is which of tried is the first that goes on.
func oldest(tried []*attempt) int {
	for i, a := range tried {
		if !a.over {
			return i
		}
	}
	return len(tried)
}

// tell tells firsts how each of its beginnings fared with those tried, the connection that was
// made, if ok, being by's: once of each, whatever became of others behind the same.
func tell(firsts transport.Firsts, tried []*attempt, by int, ok bool) {
	now := time.Now()
	for of, r := range firsts.List {
		how, any := transport.FirstSilent, false
		for i, a := range tried {
			switch {
			case a.of != of:
			case ok && i == by:
				how, any = transport.FirstMade, true
			case a.answered.Load():
				how, any = max(how, transport.FirstAnswered), true
			case a.silent(now) || a.over:
				any = true
			}
		}
		if any {
			firsts.Tell(r.Name, how)
		}
	}
}

// silentBefore reports whether one of tried was silent that was begun before by, which was made,
// and behind the same: it is not for what went first then that no answer came.
func silentBefore(tried []*attempt, by int) bool {
	now := time.Now()
	for _, a := range tried[:by] {
		if a.of == tried[by].of && a.silent(now) {
			return true
		}
	}
	return false
}
