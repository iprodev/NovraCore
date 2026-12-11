// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// The best way. Connecting takes the first of a profile's ways that
// connects, the one remembered for the network first, so that the
// connection is up soon. While connected, the engine then measures every
// way of the profile to a Novra server: how long each takes to be built,
// from the first packet to the server's welcome, the way in use measured
// the same way beside them. The fastest is remembered for the network, to
// be tried first the next time; when it reaches the same server as the way
// in use and is faster by enough, it takes the session over at once, with
// nothing that is open through the tunnel lost. A way of another server is
// taken the next time the connection is made.

var (
	bestFirst = 20 * time.Second // connected this long, the first measuring
	bestEvery = 30 * time.Minute // and then
	bestLook  = 5 * time.Second  // how often to look whether it is time
	bestBusy  = time.Minute      // something else measuring: again after this
	bestBuild = 15 * time.Second // the longest a way may take
)

// What came of a look at measuring the ways.
const (
	bestDone    = iota // measured, or nothing to choose from
	bestNotYet         // not connected, or not for long enough
	bestBusyNow        // something else measures
)

// keepBest measures the ways of the session's profile, now and then, for
// as long as the session lasts.
func (e *Engine) keepBest(s *session) {
	defer s.work.Done()
	wait := bestLook
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(wait):
		}
		switch e.best(s) {
		case bestDone:
			wait = bestEvery
		case bestBusyNow:
			wait = bestBusy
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
	var ways []int
	for i, c := range at.profile.Chains {
		if !c.Off && c.Peer() != "" {
			ways = append(ways, i)
		}
	}
	if len(ways) < 2 {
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
	for _, i := range ways {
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
	network := e.Status().Network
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
	ch, err := chain.Build(ctx, e.cfg.Registry, transport.Env{Logger: e.log}, c)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	ch.Close()
	return took, nil
}
