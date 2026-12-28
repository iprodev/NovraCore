// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// A connection that no longer answers what is asked through it (asks.go),
// though its way may still answer its own small words: another connection is
// made in its place at once, the same way, as a network that stops one after
// its first packets lets the next through as far, and it is asked through
// that. Where that brings no answer either, it is left within some eight
// seconds of the first thing that got none, for a way beside it that answers
// or another made now, what is open through the tunnel going on over that
// one. Where there is no other, or none can be made soon, it is connected
// again. The way before is to blame only where another connection answered
// what it did not; where none does, nothing is counted. A session
// that answers nothing soon after it was moved is itself what is stuck, not
// its way: the next connection has a new one.
var (
	// deadMove is how long there is to move the session to another way
	// before it is connected again.
	deadMove = 10 * time.Second
	// deadSoon: a connection that answers nothing within it of the last
	// one's being left has a new session next; and one after that is
	// waited for longer before it is left: deadWait, twice as long each
	// time, to deadWaitMax. The server itself may not reach the internet.
	deadSoon    = time.Minute
	deadWait    = 30 * time.Second
	deadWaitMax = 4 * time.Minute
	// deadRest is how long a way left so is not taken again while
	// another can be.
	deadRest = 5 * time.Minute
)

// errAnswersNothing is why a connection is left: what is asked through it
// gets no answer. errStuck is that so soon after the last that the session
// itself is taken to be stuck.
var (
	errAnswersNothing = errors.New("what is asked through the connection gets no answer")
	errStuck          = errors.New("what is asked through the session gets no answer over another way either")
)

// left is what a session keeps of the connections it left as dead.
type left struct {
	mu sync.Mutex
	// ways are when each chain was left and another answered, by index; at
	// when one was last left, and times how often in a row.
	ways  map[int]time.Time
	at    time.Time
	times int
	// moving is the chain that keepWays is to move the session off, and
	// none is closed by it where it cannot.
	moving *chain.Chain
	none   chan struct{}
}

// leaving notes that chain ch is left at now, and returns whether the
// session is to be moved off it: false where it answered nothing so soon
// after the last that a new session is what may help.
func (l *left) leaving(ch *chain.Chain, now time.Time) (none <-chan struct{}, move bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	soon := !l.at.IsZero() && now.Sub(l.at) < deadSoon+l.waitLocked()
	if soon {
		l.times++
	} else {
		l.times = 0
	}
	l.at = now
	if soon {
		return nil, false
	}
	l.moving, l.none = ch, make(chan struct{})
	return l.none, true
}

// blame notes that chain index was left at now, and that another answered
// what it did not; well, that it had done well until then (well.go).
func (e *Engine) blame(s *session, index int, well bool, now time.Time) {
	s.left.mu.Lock()
	if s.left.ways == nil {
		s.left.ways = map[int]time.Time{}
	}
	s.left.ways[index] = now
	s.left.mu.Unlock()
	if well {
		return
	}
	// Connecting again, the others go first.
	e.mu.Lock()
	defer e.mu.Unlock()
	if s.lost == nil {
		s.lost = map[int]time.Time{}
	}
	s.lost[index] = now
}

// waitLocked is how long after the last was left the next may be.
func (l *left) waitLocked() time.Duration {
	if l.times == 0 {
		return 0
	}
	return min(deadWait<<min(l.times-1, 5), deadWaitMax)
}

// notBefore is when the next connection may be left at the soonest.
func (l *left) notBefore() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.at.Add(l.waitLocked())
}

// isLeft reports whether the session is to be moved off ch.
func (l *left) isLeft(ch *chain.Chain) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return ch != nil && l.moving == ch
}

// cannot says that the session cannot be moved off ch.
func (l *left) cannot(ch *chain.Chain) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.moving == ch && l.none != nil {
		close(l.none)
		l.moving, l.none = nil, nil
	}
}

// rests reports whether chain index was left within deadRest.
func (l *left) rests(index int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	at, ok := l.ways[index]
	return ok && now.Sub(at) < deadRest
}

// leaveDead leaves ch, the session's chain at index, which answers nothing,
// nor does another connection made in its place: the session is moved off
// it. It returns nil once it was (ctx, the watch of ch, is done then), and
// else why the connection is to be made again.
func (e *Engine) leaveDead(ctx context.Context, s *session, ch *chain.Chain, index int, why error) error {
	c := s.held().Chains[index]
	none, move := s.left.leaving(ch, time.Now())
	if !move {
		e.log.Info("what is asked through the connection gets no answer, soon after the last was left for that: connecting again, with a new session", "chain", c.Stages())
		return fmt.Errorf("%w: %w", errStuck, why)
	}
	e.log.Info("what is asked through the connection gets no answer, and neither did the check of it: it is left for another way", "chain", c.Stages(), "err", why)
	s.pokeWays()
	t := time.NewTimer(knob(&deadMove))
	defer t.Stop()
	select {
	case <-ctx.Done():
		return nil
	case <-none:
	case <-t.C:
	}
	s.left.cannot(ch)
	if ctx.Err() != nil {
		return nil
	}
	return fmt.Errorf("%w: %w", errAnswersNothing, why)
}

// freshen has the stages of ch make another connection in the place of
// their way's (transport.Freshener), and reports whether one does.
func freshen(ch *chain.Chain) bool {
	done := false
	for _, st := range ch.Stages() {
		if f, ok := st.(transport.Freshener); ok && f.Fresh() {
			done = true
		}
	}
	return done
}

// pokeWays has keepWays look now.
func (s *session) pokeWays() {
	select {
	case s.waysPoke <- struct{}{}:
	default:
	}
}

// deadOrder is the order in which another way is taken for one that
// answers nothing, chain from: the ways kept beside it that answer, those to
// another address first; then the others as a session is moved to them
// (moveOrder), those to another address first too, as what stops one way to
// an address may stop all. Those left so lately come last.
func (e *Engine) deadOrder(s *session, network string, chains []config.Chain, from int, extras []*extra, skip func(i int) bool, now time.Time) []int {
	key := e.steady.key(chains[from])
	var beside, besideHere, other, here, last []int
	seen := map[int]bool{from: true}
	put := func(i int, elsewhere, same *[]int) {
		if seen[i] {
			return
		}
		seen[i] = true
		switch {
		case s.left.rests(i, now):
			last = append(last, i)
		case e.steady.key(chains[i]) != key:
			*elsewhere = append(*elsewhere, i)
		default:
			*same = append(*same, i)
		}
	}
	for _, x := range extras {
		if own, ok := ownOf(x.ch); ok && own.Silent < time.Second && standing(x.ch) && x.index < len(chains) {
			put(x.index, &beside, &besideHere)
		}
	}
	order := e.moveOrder(network, chains, from, skip, now)
	for _, i := range order {
		if !chains[i].OverDNS() {
			put(i, &other, &here)
		}
	}
	var dns []int
	for _, i := range order {
		if !seen[i] {
			seen[i] = true
			dns = append(dns, i)
		}
	}
	out := append(beside, besideHere...)
	out = append(out, other...)
	out = append(out, here...)
	out = append(out, dns...)
	return append(out, last...)
}

// askAll is probe with every target asked at once, all within the time
// given: the first that answers is enough.
func (e *Engine) askAll(ctx context.Context, ch *chain.Chain, targets []string, within time.Duration) error {
	dialer, err := ch.Dialer()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	results := make(chan error, len(targets))
	for _, target := range targets {
		go func() {
			dst, err := transport.ParseAddress(target)
			if err == nil {
				conn, derr := dialer.DialStream(ctx, dst)
				if err = derr; err == nil {
					conn.Close()
				} else if howEnded(err) == askAnswered {
					err = nil
				} else {
					err = fmt.Errorf("no stream to %s: %w", target, err)
				}
			}
			results <- err
		}()
	}
	var errs []error
	for range targets {
		err := <-results
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
