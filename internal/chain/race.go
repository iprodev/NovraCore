// SPDX-License-Identifier: AGPL-3.0-or-later

package chain

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"
)

// RaceAfter is how long a chain is tried on its own before the next one is
// started beside it. A chain that works is usually up in a second or two,
// a DNS tunnel through slow resolvers in a few; one that is blocked can
// take a minute to give up, which is what racing saves.
const RaceAfter = 3 * time.Second

// Try builds chain i, sees that it works, and returns it; or closes what
// it built and says why not. It ends soon after ctx does.
type Try func(ctx context.Context, i int) (*Chain, error)

// Failure is why chain Index did not connect.
type Failure struct {
	Index int
	Err   error
}

// Result is how a race ended.
type Result struct {
	// Index and Chain are the chain that connected first. Index is -1
	// and Chain nil if none did.
	Index int
	Chain *Chain
	// Failures are the chains that were tried and did not connect, in
	// the order Race was given them.
	Failures []Failure
	// Done is closed when every attempt has ended, and what the attempts
	// that lost had built is closed.
	Done <-chan struct{}
}

// Turn is whether a chain that was not started yet may be.
type Turn int

const (
	// InTurn: in its place.
	InTurn Turn = iota
	// Behind: once every other that may be was started.
	Behind
	// NotYet: it is passed over until it may be, as how those before it fare can
	// tell, or until nothing else is left to try.
	NotYet
	// Never: it is passed over, and not tried where nothing else is left.
	Never
)

// readyEvery is how often a chain that was not ready is asked for again.
const readyEvery = 100 * time.Millisecond

// Race tries the chains whose indexes are in order, in that order and a
// little apart, and returns the first that connects. The first is started
// at once. The next is started when the one started last has been tried
// for after on its own, or at once when an attempt fails, and both of these where
// the two come together; with after zero, only
// when an attempt fails, so that one chain is tried at a time.
//
// holds says what each chain holds (see Holds), by its index; nil holds
// nothing. A chain that holds a name an attempt in progress holds is not
// started until that attempt has ended, and the next one that holds
// nothing in use is started in its place.
//
// turn, if not nil, says whether a chain may be started now, by its index.
//
// When a chain connects, every other attempt is cancelled and what they
// build is closed, which Race does not wait for: Result.Done says when it
// is over. When ctx ends first, every attempt is cancelled and Race
// returns no chain.
func Race(ctx context.Context, order []int, holds [][]string, turn func(i int) Turn, after time.Duration, try Try) Result {
	return RaceAt(ctx, order, holds, turn, Pace{After: after}, try)
}

// Pace is how soon after one another chains are started: After, and from when From is closed
// on Sooner.
type Pace struct {
	After, Sooner time.Duration
	From          <-chan struct{}
}

// RaceAt is Race at a pace that may change.
func RaceAt(ctx context.Context, order []int, holds [][]string, turn func(i int) Turn, pace Pace, try Try) Result {
	after := pace.After
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	type outcome struct {
		at  int // the attempt's place in order
		ch  *Chain
		err error
	}
	// Room for every attempt, so that none waits to say how it went.
	outcomes := make(chan outcome, len(order))
	done := make(chan struct{})
	// over closes what was built for nothing, and what the attempts still
	// running build, once they have ended, side by side, and then says that it
	// is all over.
	over := func(running int, built *Chain) {
		go func() {
			var closing sync.WaitGroup
			shut := func(ch *Chain) {
				if ch != nil {
					closing.Go(func() { ch.Close() })
				}
			}
			shut(built)
			for ; running > 0; running-- {
				shut((<-outcomes).ch)
			}
			closing.Wait()
			close(done)
		}()
	}

	holdsOf := func(at int) []string {
		if i := order[at]; i >= 0 && i < len(holds) {
			return holds[i]
		}
		return nil
	}
	var (
		waiting  = make([]int, len(order)) // places not yet started, in order
		running  int
		held     = map[string]int{} // by the attempts that are running
		failures = make([]error, len(order))
	)
	for at := range waiting {
		waiting[at] = at
	}
	free := func(at int) bool {
		for _, name := range holdsOf(at) {
			if held[name] > 0 {
				return false
			}
		}
		return true
	}
	// next is the place in waiting of the chain to be started, of those that hold
	// nothing in use: the first in turn, else the first of those behind the
	// others, else, with none under way, the first there is; -1 for none.
	next := func() int {
		if turn == nil {
			return slices.IndexFunc(waiting, free)
		}
		behind, first := -1, -1
		for k, at := range waiting {
			if !free(at) {
				continue
			}
			switch turn(order[at]) {
			case InTurn:
				return k
			case Behind:
				if behind < 0 {
					behind = k
				}
			case Never:
				continue
			}
			if first < 0 {
				first = k
			}
		}
		if behind < 0 && running == 0 {
			return first
		}
		return behind
	}
	// start starts it, and says whether there was one.
	start := func() bool {
		k := next()
		if k < 0 {
			return false
		}
		at := waiting[k]
		waiting = slices.Delete(waiting, k, k+1)
		for _, name := range holdsOf(at) {
			held[name]++
		}
		running++
		go func() {
			ch, err := try(ctx, order[at])
			switch {
			case err != nil && ch != nil:
				ch.Close()
				ch = nil
			case err == nil && ch == nil:
				err = errors.New("chain: nothing was built")
			}
			outcomes <- outcome{at, ch, err}
		}()
		return true
	}

	// due says that a chain is to be started as soon as one may be; asked
	// again every so often where that is turn's to say. dueAt is when the next is by the
	// time, and two, that an attempt failed within a moment of that (after/20): the next is
	// started for each, or which of the two came first would say when all that follow are.
	due, two := true, false
	var dueAt time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if due && len(waiting) > 0 && start() {
			if two && len(waiting) > 0 {
				start()
			}
			due, two = false, false
			if after > 0 {
				if timer != nil {
					timer.Stop()
				}
				timer, dueAt = time.NewTimer(after), time.Now().Add(after)
			}
		}
		if running == 0 {
			// Nothing runs, and so nothing is held: every chain that was to
			// be was started, and each has failed.
			break
		}
		var tick <-chan time.Time
		switch {
		case len(waiting) == 0:
		case due && turn != nil:
			tick = time.After(readyEvery)
		case !due && timer != nil:
			tick = timer.C
		}
		select {
		case <-ctx.Done():
			over(running, nil)
			return Result{Index: -1, Failures: failed(order, failures), Done: done}
		case <-tick:
			due = true
		case <-pace.From:
			if pace.From = nil; timer != nil && pace.Sooner < after {
				timer.Stop()
				dueAt = dueAt.Add(pace.Sooner - after)
				timer = time.NewTimer(time.Until(dueAt))
			}
			after = min(after, pace.Sooner)
		case o := <-outcomes:
			running--
			for _, name := range holdsOf(o.at) {
				held[name]--
			}
			if o.err == nil && ctx.Err() != nil {
				// Built as the race was called off: select chose this
				// outcome over the end of ctx, which was there as well.
				// A race called off comes to nothing.
				over(running, o.ch)
				return Result{Index: -1, Failures: failed(order, failures), Done: done}
			}
			if o.err == nil {
				cancel() // the others
				over(running, nil)
				return Result{Index: order[o.at], Chain: o.ch, Failures: failed(order, failures), Done: done}
			}
			failures[o.at] = o.err
			two = !due && timer != nil && time.Until(dueAt) <= after/20
			due = true
		}
	}
	close(done)
	return Result{Index: -1, Failures: failed(order, failures), Done: done}
}

// failed lists the attempts that failed, in order.
func failed(order []int, failures []error) []Failure {
	var out []Failure
	for at, err := range failures {
		if err != nil {
			out = append(out, Failure{Index: order[at], Err: err})
		}
	}
	return out
}
