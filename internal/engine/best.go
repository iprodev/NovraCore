// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// The best way. Connecting takes the first of a profile's ways that
// connects, the one remembered for the network first, so that the
// connection is up soon. While connected, where the way in use is slow
// (bestSlow), the engine measures the other ways of the profile to a Novra
// server: how long each takes to be built, from the first packet to the
// server's welcome, the way in use measured the same way beside them; of
// the others only one of each kind of way to each address, one after the
// other, and none that did not hold on this network lately (steady.go). The
// fastest is remembered for the network, to be tried first the next time;
// when it reaches the same server as the way in use and is faster by
// enough, it takes the session over at once, with nothing that is open
// through the tunnel lost. A way of another server is taken the next time
// the connection is made. A way that answers soon is not measured against:
// a device that tries every way of a server, again and again, is one a
// censor sees.
//
// Ways over DNS are not measured against the others: their queries are
// small, so they are built soon, and they carry little. Where a profile has
// other ways, a way over DNS is never taken for being fast, and while one
// carries the session the others are measured every few minutes: the
// first that answers takes the session over, at once, a way of another
// server too, though what is open through the tunnel is lost then.

var (
	bestFirst  = time.Minute            // connected this long, the first look whether the way in use is slow
	bestSlow   = 400 * time.Millisecond // a way that answers later is slow: the others are measured
	bestAgain  = 2 * time.Minute        // not slow: looked at again after this
	bestSpaced = 2 * time.Second        // between two ways measured
	bestEvery  = 30 * time.Minute       // measured: again after this, at the soonest
	bestOffDNS = 2 * time.Minute        // and then, while a way over DNS is in use,
	bestDNSMax = 8 * time.Minute        // twice as long each time, to this
	bestLook   = 5 * time.Second        // how often to look whether it is time
	bestBusy   = time.Minute            // something else measuring: again after this
	bestBuild  = 15 * time.Second       // the longest a way may take
)

// What came of a look at measuring the ways.
const (
	bestDone    = iota // measured, or nothing to choose from
	bestNotYet         // not connected, or not for long enough
	bestBusyNow        // something else measures
	bestOnDNS          // a way over DNS is still in use, beside others
	bestNotSlow        // the way in use answers soon: nothing measured
)

// keepBest measures the ways of the session's profile, now and then, for
// as long as the session lasts.
func (e *Engine) keepBest(s *session) {
	defer s.work.Done()
	wait, onDNS := bestLook, time.Duration(0)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(wait):
		}
		r := e.best(s)
		if r != bestOnDNS {
			onDNS = 0
		}
		switch r {
		case bestDone:
			wait = bestEvery
		case bestBusyNow:
			wait = bestBusy
		case bestOnDNS:
			onDNS = min(max(2*onDNS, bestOffDNS), bestDNSMax)
			wait = onDNS
		case bestNotSlow:
			wait = bestAgain
		default:
			wait = bestLook
		}
	}
}

// measured is how long a way took to be built.
type measured struct {
	index int
	took  time.Duration
}

// best measures the profile's ways once, remembers the fastest, and moves
// the session to it where it can.
func (e *Engine) best(s *session) int {
	look := make(chan lookReply, 1)
	if err := e.send(s.ctx, command{look: look}); err != nil {
		return bestNotYet
	}
	at := <-look
	if at.err != nil || at.gen != s.gen || time.Since(at.since) < bestFirst {
		return bestNotYet
	}
	// Not where ways keep being lost, nor soon after the session had to
	// leave one: changing a way that works for one that is a little
	// faster is how a session goes back and forth on such a network.
	if !at.profile.Chains[at.index].OverDNS() {
		if e.steady.unsteady(e.netNow(), time.Now()) || time.Since(time.Unix(0, e.forcedAt.Load())) < calmFor {
			return bestNotSlow
		}
	}
	// Measured: the way in use, and of the others one of each kind of
	// way to each address, leaving out those that did not hold on this
	// network lately: a device that tries every way of a server, one
	// after the other, is one a censor sees.
	network := e.netNow()
	now := time.Now()
	var ways, others []int
	seen := map[string]bool{}
	for i, c := range at.profile.Chains {
		if c.Off || c.Peer() == "" {
			continue
		}
		if i != at.index {
			if e.steady.resting(network, c, now) || e.steady.shaky(network, c, now) {
				continue
			}
			k := e.steady.key(c) + " " + kindOf(c)
			if c.OverDNS() {
				k = c.Digest()
			}
			if seen[k] {
				continue
			}
			seen[k] = true
		}
		ways = append(ways, i)
		if !c.OverDNS() {
			others = append(others, i)
		}
	}
	// The ways over DNS are left out where there are others; a way over
	// DNS in use is then given up for any of those that answers.
	onDNS := at.profile.Chains[at.index].OverDNS() && len(others) > 0
	if !onDNS {
		// Measured only where the way in use is slow.
		rtt := chainRTT(e.out.active())
		if rtt == 0 || rtt < bestSlow {
			e.log.Debug("the way in use answers soon: the others are not measured", "rtt", rtt.String())
			return bestNotSlow
		}
		e.log.Info("the way in use is slow: the others are measured", "rtt", rtt.Round(time.Millisecond).String())
	}
	if len(others) > 0 {
		ways = others
	}
	if len(ways) < 2 && !onDNS {
		return bestDone // nothing to choose from
	}
	if e.busy.Load() {
		// A speed test, or a look for a faster way to WARP: measuring
		// beside it would muddle both.
		return bestBusyNow
	}

	var own time.Duration
	fastest := measured{index: -1}
	answered := 0
	for k, i := range ways {
		if k > 0 {
			select {
			case <-time.After(bestSpaced):
			case <-s.ctx.Done():
				return bestDone
			}
		}
		took, err := e.measureWay(s.ctx, at.profile.Chains[i])
		if s.ctx.Err() != nil {
			return bestDone
		}
		if err != nil {
			e.log.Debug("a way could not be measured", "chain", i, "err", err)
			continue
		}
		answered++
		if i == at.index {
			own = took
		}
		if fastest.index < 0 || took < fastest.took {
			fastest = measured{index: i, took: took}
		}
	}
	if onDNS {
		return e.offDNS(s, at, fastest, len(ways), answered)
	}
	if fastest.index < 0 {
		return bestDone
	}
	chosen := at.profile.Chains[at.index]
	e.log.Info("the ways measured", "ways", len(ways), "answered", answered,
		"in use", at.index, "in use took", own.Round(time.Millisecond).String(),
		"fastest", fastest.index, "fastest took", fastest.took.Round(time.Millisecond).String())
	if fastest.index == at.index || !fasterBy(fastest.took, own) {
		return bestDone
	}
	network = e.Status().Network
	if e.cfg.Memory != nil {
		if err := e.cfg.Memory.Remember(at.profile.ID, network, at.profile.Chains[fastest.index].Digest()); err != nil {
			e.log.Debug("the fastest way could not be noted", "err", err)
		}
	}
	if at.profile.Chains[fastest.index].Peer() != chosen.Peer() {
		e.log.Info("a way to another server is faster: it is tried first the next time", "chain", fastest.index)
		return bestDone
	}
	x, err := e.addWay(s, at, fastest.index, s.settings.Ways.Kind() == config.WaysSplit)
	if err != nil {
		e.log.Debug("the faster way could not carry the session", "chain", fastest.index, "err", err)
		return bestDone
	}
	if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: fastest.index, chain: x.ch, why: "it answers sooner"}); err != nil {
		e.log.Debug("the faster way was not taken", "chain", fastest.index, "err", err)
	}
	return bestDone
}

// offDNS moves the session off the way over DNS in use to the fastest of
// the other ways measured, fastest.index -1 when none answered: one of the
// same server carries the session too and takes it over, nothing open
// through the tunnel lost; one of another server, or one that cannot carry
// the session beside, takes the place of the chain in use, and what is
// open through the tunnel is lost, as when connecting again.
func (e *Engine) offDNS(s *session, at lookReply, fastest measured, ways, answered int) int {
	e.log.Info("the ways not over DNS measured", "ways", ways, "answered", answered, "fastest", fastest.index)
	if fastest.index < 0 {
		return bestOnDNS
	}
	if e.cfg.Memory != nil {
		if err := e.cfg.Memory.Remember(at.profile.ID, e.Status().Network, at.profile.Chains[fastest.index].Digest()); err != nil {
			e.log.Debug("the way found could not be noted", "err", err)
		}
	}
	const why = "a way not over DNS answers"
	if at.profile.Chains[fastest.index].Peer() == at.profile.Chains[at.index].Peer() {
		x, err := e.addWay(s, at, fastest.index, s.settings.Ways.Kind() == config.WaysSplit)
		switch {
		case err == nil:
			if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: fastest.index, chain: x.ch, why: why}); err != nil {
				e.log.Debug("the way not over DNS was not taken", "chain", fastest.index, "err", err)
				return bestOnDNS
			}
			return bestDone
		case !errors.Is(err, errNotShared):
			e.log.Debug("the way not over DNS could not carry the session", "chain", fastest.index, "err", err)
			return bestOnDNS
		}
	}
	ch, err := e.buildWay(s, at, fastest.index)
	if err != nil {
		e.log.Debug("the way not over DNS could not be built", "chain", fastest.index, "err", err)
		return bestOnDNS
	}
	if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: fastest.index, chain: ch, why: why + "; what was open is closed"}); err != nil {
		e.log.Debug("the way not over DNS was not taken", "chain", fastest.index, "err", err)
		return bestOnDNS
	}
	return bestDone
}

// buildWay builds chain i of the session's profile on its own, as
// connecting does, and sees that it carries traffic.
func (e *Engine) buildWay(s *session, at lookReply, i int) (*chain.Chain, error) {
	ctx, cancel := context.WithTimeout(s.ctx, buildTimeout)
	defer cancel()
	network := e.Status().Network
	c := e.resolversFor(ctx, s, i, network)
	env := transport.Env{Logger: e.log, Keep: s.keep, Split: at.settings.Ways.Kind() == config.WaysSplit, Renew: renewalOf(at.settings.Ways), Lanes: at.settings.Ways.LaneCount(), Ways: e.wayNews(s, at.profile.Chains[i]), Web: e.web(), RTC: e.rtc(), Names: e.names, CDN: e.cdnAddresses}
	ch, err := chain.Build(ctx, e.cfg.Registry, env, c)
	if err != nil {
		return nil, err
	}
	if err := e.probe(ctx, ch, at.settings.Health.Targets); err != nil {
		ch.Close()
		return nil, fmt.Errorf("%s is up and %w: %w", ch.String(), errCarriesNothing, err)
	}
	inherit(ctx, ch)
	return ch, nil
}

// fasterBy reports whether a way that took took is faster by enough than
// one that took own: own unknown (the way in use did not answer this
// time) counts as slower.
func fasterBy(took, own time.Duration) bool {
	if own <= 0 {
		return true
	}
	return float64(took) <= fasterShare*float64(own) && own-took >= fasterMargin
}

// measureWay builds a chain alone, with a session of its own, and closes
// it: how long that took. The way in use is measured the same way.
func (e *Engine) measureWay(ctx context.Context, c config.Chain) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, bestBuild)
	defer cancel()
	start := time.Now()
	ch, err := chain.Build(ctx, e.cfg.Registry, transport.Env{Logger: e.log, Web: e.web(), RTC: e.rtc(), Names: e.names, CDN: e.cdnAddresses}, c)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	ch.Close()
	return took, nil
}

// chainRTT is how soon the way of ch answers, as its stages know it; 0
// while not known.
func chainRTT(ch *chain.Chain) time.Duration {
	if ch == nil {
		return 0
	}
	var rtt time.Duration
	for _, st := range ch.Stages() {
		if t, ok := st.(transport.Timed); ok {
			rtt = max(rtt, t.RTT())
		}
	}
	return rtt
}
