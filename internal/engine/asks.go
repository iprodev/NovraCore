// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/transport"
)

// What the applications ask through the tunnel tells soonest that it is
// dead: a connection whose way answers its own small words, or lets a
// trickle through, while no stream opens and no name is answered, is one
// the user sees as stopped. So what is asked is kept count of: once deadAsks
// in a row have waited, the first for deadAfter, with next to nothing
// coming, the connection is checked at once (watch), and if that gets no
// answer either within deadProbe, it is left for another way
// (dead.go).
var (
	// deadAsks is how many must wait in a row, each for deadWaited at
	// least, and the first for deadAfter; or one and a half times and three times what
	// a word takes there and back, where that is longer.
	deadAsks   = 3
	deadWaited = 1500 * time.Millisecond
	deadAfter  = 3 * time.Second
	// deadLate: what was answered only after it counts as not answered.
	deadLate = 5 * time.Second
	// deadTrickle is how many bytes a second may come meanwhile, or be taken
	// by the far end (moved): with more, something is carried, a download or
	// an upload, and what is asked waits behind it.
	deadTrickle = 4 << 10
	// deadLook is how often it is looked at, and deadProbe how long the
	// check may take.
	deadLook  = 500 * time.Millisecond
	deadProbe = 4 * time.Second
	// deadAgain is how long after a check that was answered, or found the
	// line stalling, the next is made, twice as long each time, to
	// deadAgainMax, until something asked is answered.
	deadAgain    = 10 * time.Second
	deadAgainMax = 2 * time.Minute
)

// asks are what is asked through the tunnel and waits: streams to open, and
// names to look up.
type asks struct {
	mu      sync.Mutex
	waiting map[*ask]struct{}
	// trip is how long a word takes there and back over the way in use, where that is
	// known (over): over one that takes seconds, nothing is answered sooner.
	trip time.Duration
	// answered is when one was last answered, or a chain set; came, the
	// bytes received by then.
	answered time.Time
	came     uint64
	// missed are those that ended without an answer since, having waited;
	// first is when the first of them was asked, or answered where that
	// was later, and firstCame the bytes received by then.
	missed    int
	first     time.Time
	firstCame uint64
}

// ask is one thing asked: when, and the bytes that had come by then.
type ask struct {
	at   time.Time
	came uint64
}

// begin notes something asked now, came bytes having been received.
func (a *asks) begin(now time.Time, came uint64) *ask {
	q := &ask{at: now, came: came}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waiting == nil {
		a.waiting = map[*ask]struct{}{}
	}
	a.waiting[q] = struct{}{}
	return q
}

// How something asked ended.
type askEnd int

const (
	askAnswered   askEnd = iota // the far end answered
	askUnanswered               // nothing answered in the time it had
	askNeither                  // says nothing of the far end: the way itself ended
)

// end notes how q ended.
func (a *asks) end(q *ask, how askEnd, now time.Time, came uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.waiting, q)
	from, fromCame := a.from(q)
	switch {
	case how == askAnswered && now.Sub(q.at) < max(deadLate, 3*a.trip):
		a.anew(now, came)
		return
	case how == askNeither:
		return
	}
	if now.Sub(from) < max(deadWaited, a.trip*3/2) {
		return // given up on soon
	}
	if a.missed == 0 || from.Before(a.first) {
		a.first, a.firstCame = from, fromCame
	}
	a.missed++
}

// over says how long a word takes there and back over the way in use; 0 where that is not
// known.
func (a *asks) over(trip time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.trip = trip
}

// from is since when q waits: since it was asked, or since something was
// last answered.
func (a *asks) from(q *ask) (time.Time, uint64) {
	if q.at.Before(a.answered) {
		return a.answered, a.came
	}
	return q.at, q.came
}

// anew begins the count again. Called with a.mu held.
func (a *asks) anew(now time.Time, came uint64) {
	a.answered, a.came, a.missed = now, came, 0
}

// reset begins the count again: another chain is dialled through, or the
// one in use was found to answer.
func (a *asks) reset(now time.Time, came uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.anew(now, came)
}

// lastAnswer is when something asked was last answered.
func (a *asks) lastAnswer() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.answered
}

// dead reports whether what is asked gets no answer: deadAsks in a row
// waited, the first for deadAfter, while next to nothing came; and since
// when.
func (a *asks) dead(now time.Time, came uint64) (since time.Time, dead bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	n, least := a.missed, a.firstCame
	if n > 0 {
		since = a.first
	}
	for q := range a.waiting {
		from, fromCame := a.from(q)
		if now.Sub(from) < max(deadWaited, a.trip*3/2) {
			continue
		}
		if n++; since.IsZero() || from.Before(since) {
			since, least = from, fromCame
		}
	}
	if n < deadAsks {
		return time.Time{}, false
	}
	waited := now.Sub(since)
	if waited < max(deadAfter, 3*a.trip) || float64(came-least) > waited.Seconds()*float64(deadTrickle) {
		return time.Time{}, false
	}
	return since, true
}

// howEnded is how something asked through the tunnel ended, by its error.
// What the far end said counts as an answer, whatever it said: what was
// asked for was not to be had, but the tunnel answers.
func howEnded(err error) askEnd {
	var told *transport.DialError
	switch {
	case err == nil, errors.As(err, &told) && told.Told, transport.CodeOf(err) == transport.DialConnectionRefused:
		return askAnswered
	case errors.Is(err, carrier.ErrNoAnswer), errors.Is(err, context.Canceled), transport.CodeOf(err) == transport.DialTimeout:
		return askUnanswered
	}
	return askNeither
}

// ask notes something asked through the tunnel, until the function it
// returns is told how it ended.
func (o *outbound) ask() func(error) {
	q := o.asks.begin(time.Now(), o.moved())
	return func(err error) { o.asks.end(q, howEnded(err), time.Now(), o.moved()) }
}

// askingClient is a resolver's client reached through the tunnel: what is
// asked of it is kept count of.
type askingClient struct {
	carrier.Client
	out *outbound
}

// Prepare is carrier.Prepare's: none of what an application asks, it is not counted.
func (c askingClient) Prepare() { carrier.Prepare(c.Client) }

func (c askingClient) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	if !c.out.carriesStreams() {
		return c.Client.Exchange(ctx, query)
	}
	ended := c.out.ask()
	response, took, err := c.Client.Exchange(ctx, query)
	ended(err)
	return response, took, err
}
