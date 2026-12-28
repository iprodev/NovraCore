// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
)

// A way over DNS beside the others. It carries little, and so it is the last there is to
// go to; but it takes some seconds to be made, and where a network stops the others one after
// another each of those takes as long to come to nothing. So at the first sign of trouble one
// is made beside them, and joins the session: the way in use does not hold there, or answers
// nothing that is asked through it, or is down; or every way was silent for dnsSilent. The
// session goes over it by itself while no other way answers, and off it as soon as one does.
//
// It does not count among the ways kept ready, and does not take the place of the way in use
// before each of the others was tried once (keepWays): the first of those that answers has the
// session. dnsCalm after the trouble was over it is let go; and where it could not be made it
// is tried again dnsAgain later, the next one the profile has.
var (
	dnsSilent = 1500 * time.Millisecond
	dnsCalm   = time.Minute
	dnsAgain  = 20 * time.Second
	// dnsBuild is the longest one may take to be made: through resolvers, a handshake of
	// several round trips over them.
	dnsBuild = 20 * time.Second
)

// besideDNS is that way of a session.
type besideDNS struct {
	e *Engine
	s *session

	mu sync.Mutex
	at lookReply
	// since is when the trouble began, zero while there is none; calm, since when there is
	// none, one having been made.
	since, calm time.Time
	under       bool      // one is being made
	not         time.Time // none is made before
	tried       int       // how many were, for the next one's turn
	x           *extra
}

// making reports whether one is being made.
func (b *besideDNS) making() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.under
}

// tell has b know how the session does: whether it is in trouble, now. at says what it is on.
func (b *besideDNS) tell(at lookReply, trouble bool, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !trouble {
		if b.since = (time.Time{}); b.calm.IsZero() {
			b.calm = now
		}
		if b.x != nil && now.Sub(b.calm) >= knob(&dnsCalm) {
			b.e.log.Info("the ways not over DNS carry the session again: the one over DNS made beside them is let go", "chain", b.x.ch.String())
			b.letGoLocked()
		}
		return
	}
	if b.calm = (time.Time{}); b.since.IsZero() {
		b.since = now
	}
	b.at = at
	b.makeLocked(now)
}

// makeLocked begins to make one, where there is none and it is time. Under b.mu.
func (b *besideDNS) makeLocked(now time.Time) {
	if b.x != nil || b.under || b.since.IsZero() || now.Before(b.not) || b.s.ctx.Err() != nil {
		return
	}
	i, at, since := b.next(now), b.at, b.since
	if i < 0 {
		return
	}
	b.tried++
	b.under = true
	b.e.log.Info("the ways of the session are in trouble: one over DNS is made beside them", "chain", at.profile.Chains[i].Stages())
	b.s.work.Go(func() { b.make(at, i, since) })
}

// next is the chain over DNS whose turn it is, of the server in use; -1, there is none, or the
// one in use is. Under b.mu.
func (b *besideDNS) next(now time.Time) int {
	chains := b.at.profile.Chains
	var ways []int
	for _, i := range b.e.orderFresh(chains, "", b.e.netNow(), now) {
		if c := chains[i]; c.OverDNS() && !c.Off && c.Peer() == chains[b.at.index].Peer() {
			ways = append(ways, i)
		}
	}
	if len(ways) == 0 || chains[b.at.index].OverDNS() {
		return -1
	}
	return ways[b.tried%len(ways)]
}

func (b *besideDNS) make(at lookReply, i int, since time.Time) {
	e, s := b.e, b.s
	network, c, began := e.netNow(), at.profile.Chains[i], time.Now()
	x, steps, err := e.addDNS(s, at, i, since)
	if err != nil && s.ctx.Err() == nil {
		e.log.Info("the way over DNS made beside the others did not answer", "chain", c.Stages(), "err", err, "again in", knob(&dnsAgain).String())
		e.keepTry(s, network, c, attempt{took: time.Since(began), err: err, phases: steps.Milliseconds(), trouble: time.Since(since)})
		s.tellSoon(false)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.under = false
	switch {
	case s.ctx.Err() != nil:
		if x != nil {
			x.ch.Close()
		}
	case err != nil:
		b.not = time.Now().Add(knob(&dnsAgain))
		s.work.Go(func() {
			// Whatever the session's ways are waited for meanwhile.
			select {
			case <-time.After(knob(&dnsAgain)):
				b.mu.Lock()
				defer b.mu.Unlock()
				b.makeLocked(time.Now())
			case <-s.ctx.Done():
			}
		})
	default:
		e.log.Info("the way over DNS answers beside the others, and carries the session while they do not", "chain", x.ch.String(), "after the trouble began", time.Since(since).Round(100*time.Millisecond).String())
		b.x = x
		s.pokeWays()
	}
}

// addDNS makes chain i, one over DNS, join the session, which was in trouble since then.
func (e *Engine) addDNS(s *session, at lookReply, i int, since time.Time) (*extra, *phase.Phases, error) {
	steps := phase.New()
	x, _, err := e.addWayOnce(s.ctx, s, at, i, addWay{split: at.settings.Ways.Kind() == config.WaysSplit, within: knob(&dnsBuild), most: knob(&provesMove), steps: steps, trouble: since})
	return x, steps, err
}

// up is the way, where there is one that answers.
func (b *besideDNS) up() *extra {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.x == nil || !standing(b.x.ch) {
		return nil
	}
	return b.x
}

// name is what the status says of it; "" for none.
func (b *besideDNS) name() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.x == nil {
		return ""
	}
	return b.x.ch.String()
}

// take gives the way to whoever has the session go on over it alone from now on.
func (b *besideDNS) take() *extra {
	b.mu.Lock()
	defer b.mu.Unlock()
	x := b.x
	b.x, b.since, b.calm = nil, time.Time{}, time.Time{}
	return x
}

func (b *besideDNS) letGoLocked() {
	if b.x != nil {
		go b.x.ch.Close()
		b.x = nil
	}
}

// close lets it go, the session being over.
func (b *besideDNS) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.x != nil {
		b.x.ch.Close()
		b.x = nil
	}
}

// Connecting, the ways over DNS wait for the others: dnsFirst long, or until each of those came
// to nothing. Then they are tried beside those that are being tried yet; and once one connected
// it waits for dnsWaits more, as whatever else connects carries more.
var (
	dnsFirst = 10 * time.Second
	dnsWaits = 5 * time.Second
)

// raced is how the race of the ways not over DNS ended (connect): ok false, called off;
// overShort, the way that connected went over short connections beside the race.
type raced struct {
	chain.Result
	ok, overShort bool
}

// withDNS waits for how the race of the others ends, which others tells, and tries beside it
// the ways over DNS, chains of the profile, by try. Where one of those is to have the session,
// it is what byDNS says, and others is yet to be read; else o says how it all ended, with why
// those over DNS came to nothing too. The race over, one of the others may yet come up over
// short connections (shortBeside): shortUp says so then, and took takes it.
func (e *Engine) withDNS(ctx context.Context, s *session, dns []int, holds [][]string, try chain.Try, others chan raced, shortUp <-chan struct{}, took func(raced) raced) (o raced, byDNS chain.Result) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	first, waits := time.NewTimer(knob(&dnsFirst)), time.NewTimer(time.Hour)
	defer first.Stop()
	defer waits.Stop()
	var ended *raced // the others', none of which connected
	came, begun := make(chan chain.Result, 1), false
	begin := func() {
		if begun || len(dns) == 0 {
			return
		}
		begun = true
		s.work.Go(func() {
			r := chain.Race(ctx, dns, holds, nil, e.raceAfter, try)
			came <- r
			<-r.Done
		})
	}
	var up, failed chain.Result
	over := false // those over DNS came to nothing
	// without ends it with o: those over DNS are called off, and what came of them is closed.
	without := func(o raced) (raced, chain.Result) {
		o.Failures = append(slices.Clone(o.Failures), failed.Failures...)
		e.shut(up.Chain)
		if begun && !over && up.Chain == nil {
			s.work.Go(func() { e.shut((<-came).Chain) })
		}
		return o, chain.Result{}
	}
	var late <-chan struct{} // shortUp, once the race is over
	for {
		select {
		case <-late:
			if o := took(*ended); o.Chain != nil {
				return without(o)
			}
			late = nil
		case o := <-others:
			if o.Chain != nil || !o.ok {
				return without(o)
			}
			late = shortUp
			ended = &o
			begin()
			switch {
			case up.Chain != nil:
				others <- o
				return raced{}, up
			case over || !begun:
				return without(o)
			}
		case <-first.C:
			begin()
		case r := <-came:
			switch {
			case r.Chain == nil:
				failed, over = r, true
				if ended != nil {
					o := *ended
					o.Failures, o.ok = append(slices.Clone(o.Failures), r.Failures...), ctx.Err() == nil
					return o, chain.Result{}
				}
			case ended != nil:
				others <- *ended
				return raced{}, r
			default:
				up = r
				waits.Reset(knob(&dnsWaits))
			}
		case <-waits.C:
			if up.Chain != nil {
				e.log.Info("connected over DNS: the other ways are being tried yet, and the first of them that connects has the session")
				return raced{}, up
			}
		}
	}
}

// offDNSBy has the session, which connected by chain index, one over DNS, go on over the chain
// that won the race of the others since, if one did.
func (e *Engine) offDNSBy(s *session, index int, r raced) {
	if r.Chain == nil {
		s.triedAll.Store(r.ok) // each had its turn
		return
	}
	if e.cfg.Memory != nil {
		if err := e.cfg.Memory.Remember(s.held().ID, e.netNow(), s.held().Chains[r.Index].Digest()); err != nil {
			e.log.Debug("which chain connected could not be noted", "err", err)
		}
	}
	for tick := time.NewTicker(20 * time.Millisecond); ; {
		look := make(chan lookReply, 1)
		if err := e.send(s.ctx, command{look: look}); err != nil {
			tick.Stop()
			e.shut(r.Chain)
			return
		}
		if at := <-look; at.err == nil {
			tick.Stop()
			inherit(s.ctx, r.Chain)
			if err := e.swap(swapCommand{gen: s.gen, index: index, to: r.Index, chain: r.Chain, why: "a way not over DNS connected"}); err != nil {
				e.log.Debug("the way that connected after the one over DNS was not taken", "err", err)
			}
			return
		}
		<-tick.C // it is not known yet that the one over DNS connected
	}
}
