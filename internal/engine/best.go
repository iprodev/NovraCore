// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
)

// The best way. Connecting takes the first of a profile's ways that
// connects, the one remembered for the network first, so that the
// connection is up soon. While connected, where the way in use is slow
// (bestSlow), the engine measures the other ways of the profile to a Novra
// server: how long each takes to be built, from the first packet to the
// server's welcome, the way in use measured the same way before them; of
// the others only one of each kind of way to each address, one after the
// other, and none that did not hold on this network lately (steady.go). The
// first that carries and is faster by enough than the way in use takes the
// session over at once, with nothing that is open through the tunnel lost, is
// remembered for the network, to be tried first the next time, and those after
// it are not measured. A way of another server is taken the next time
// the connection is made. A way that answers soon is not measured against:
// a device that tries every way of a server, again and again, is one a
// censor sees.
//
// Measuring many takes minutes. What has to be so for it to begin is looked at
// again before each: the line may have stalled since, or the session have gone
// to another way, against which nothing was measured. Then it stops, and goes
// on some minutes later, where it may, with those that were not measured yet.
//
// Ways over DNS are not measured against the others: their queries are
// small, so they are built soon, and they carry little. Where a profile has
// other ways, a way over DNS is never taken for being fast, and while one
// carries the session the others are tried at once, and then every few minutes, one at a
// time, each with one connection, in the order exitOrder gives: the first
// that answers takes the session over, at once, a way of another server
// too, though what is open through the tunnel is lost then. Nothing is
// measured where the line stalled lately: every way is slow then.

// knobs guards the settings above and others that tests change (knob,
// setKnobs) against the goroutines of a session that ends after its test
// has.
var knobs sync.RWMutex

// knob is the setting at d.
func knob[T any](d *T) T {
	knobs.RLock()
	defer knobs.RUnlock()
	return *d
}

// setKnobs changes settings, in set: for tests.
func setKnobs(set func()) {
	knobs.Lock()
	defer knobs.Unlock()
	set()
}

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
	// bestStalled: the line stalled within it (every way silent
	// together), nothing is measured.
	bestStalled = 2 * time.Minute
)

// What came of a look at measuring the ways.
const (
	bestDone    = iota // measured, or nothing to choose from
	bestNotYet         // not connected, or not for long enough
	bestBusyNow        // something else measures
	bestOnDNS          // a way over DNS is still in use, beside others
	bestNotSlow        // the way in use answers soon, or it is no time to measure
)

// pokeBest wakes keepBest.
func (s *session) pokeBest() {
	if s.bestPoke == nil {
		return
	}
	select {
	case s.bestPoke <- struct{}{}:
	default:
	}
}

// keepBest measures the ways of the session's profile, now and then, for
// as long as the session lasts.
func (e *Engine) keepBest(s *session) {
	defer s.work.Done()
	wait, onDNS := knob(&bestLook), time.Duration(0)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(wait):
		case <-s.bestPoke:
			// On a way over DNS again: looked at as one just taken.
			onDNS = 0
		}
		r := e.best(s)
		if r != bestOnDNS {
			onDNS = 0
		}
		switch r {
		case bestDone:
			wait = knob(&bestEvery)
		case bestBusyNow:
			wait = bestBusy
		case bestOnDNS:
			onDNS = min(max(2*onDNS, knob(&bestOffDNS)), knob(&bestDNSMax))
			wait = onDNS
		case bestNotSlow:
			wait = knob(&bestAgain)
		default:
			wait = knob(&bestLook)
		}
	}
}

// measured is how long a way took to be built.
type measured struct {
	index int
	took  time.Duration
}

// notNow says why the ways are not to be measured now, "" where they may be: not where ways
// keep being lost, nor soon after the session had to leave one, nor soon after the line
// stalled: changing a way that works for one that is a little faster is how a session goes
// back and forth on such a network, and on a line that stalls every way is slow. Nor where
// the way in use, which answers as rtt says, is not slow.
func (e *Engine) notNow() (why string, rtt time.Duration) {
	rtt = chainRTT(e.out.active())
	switch {
	case e.steady.unsteady(e.netNow(), time.Now()):
		return "ways are being lost", rtt
	case time.Since(time.Unix(0, e.forcedAt.Load())) < calmFor:
		return "the session had to leave a way", rtt
	case time.Since(time.Unix(0, e.stalledAt.Load())) < knob(&bestStalled):
		return "the line stalled", rtt
	case rtt == 0 || rtt < knob(&bestSlow):
		return "the way in use answers soon", rtt
	}
	return "", rtt
}

// stopsBest says why the measuring of the ways, begun as at says, is not to go on; "" where
// it is.
func (e *Engine) stopsBest(s *session, at lookReply) string {
	look := make(chan lookReply, 1)
	if err := e.send(s.ctx, command{look: look}); err != nil {
		return "the session is over"
	}
	if now := <-look; now.err != nil || now.gen != at.gen || now.index != at.index || !now.since.Equal(at.since) {
		return "the session is on another way"
	}
	if e.busy.Load() {
		return "something else is measured"
	}
	why, _ := e.notNow()
	return why
}

// best measures the profile's ways, one after the other, until one is found that is faster
// by enough than the way in use, and moves the session to it.
func (e *Engine) best(s *session) int {
	look := make(chan lookReply, 1)
	if err := e.send(s.ctx, command{look: look}); err != nil {
		return bestNotYet
	}
	at := <-look
	if at.err != nil || at.gen != s.gen {
		return bestNotYet
	}
	if at.profile.Chains[at.index].OverDNS() {
		// At once: each of the others has its turn, and then again after a while. But where
		// they had it before one over DNS was taken, or are having it.
		switch {
		case s.racing.Load():
			return bestNotYet
		case s.triedAll.Swap(false):
			return bestOnDNS
		}
		return e.offDNS(s, at)
	}
	if time.Since(at.since) < knob(&bestFirst) {
		return bestNotYet
	}
	why, rtt := e.notNow()
	if why != "" {
		e.log.Debug("the ways are not measured now", "why", why, "rtt", rtt.String())
		return bestNotSlow
	}
	// Measured: the way in use, and of the others one of each kind of
	// way to each address, leaving out those that did not hold on this
	// network lately, and those that were measured lately: a device that
	// tries every way of a server, one after the other, is one a censor sees.
	network := e.netNow()
	now := time.Now()
	var others, overDNS []int
	seen, not := map[string]bool{}, e.notUsed(network, at.profile.Chains)
	for i, c := range at.profile.Chains {
		if c.Off || c.Peer() == "" || i == at.index || not[i] || e.steady.restsFor(network, c, now) || e.steady.shaky(network, c, now) {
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
		if on, ok := s.bestTried[network+" "+c.Digest()]; ok && now.Sub(on) < knob(&bestEvery) {
			continue
		}
		if c.OverDNS() {
			overDNS = append(overDNS, i)
		} else {
			others = append(others, i)
		}
	}
	// The ways over DNS are left out where there are others.
	if len(others) == 0 {
		others = overDNS
	}
	if len(others) == 0 {
		return bestDone // nothing to choose from
	}
	e.log.Info("the way in use is slow: the others are measured", "rtt", rtt.Round(time.Millisecond).String())
	if e.busy.Load() {
		// A speed test, or a look for a faster way to WARP: measuring
		// beside it would muddle both.
		return bestBusyNow
	}

	// The way in use first: the others are measured against it.
	own := measured{index: at.index}
	fastest, answered := measured{index: -1}, 0 // of those to another server
	for k, i := range append([]int{at.index}, others...) {
		if k > 0 {
			select {
			case <-time.After(knob(&bestSpaced)):
			case <-s.ctx.Done():
				return bestDone
			}
			if why := e.stopsBest(s, at); why != "" {
				e.log.Info("the measuring of the ways stops, to go on later", "why", why, "measured", k-1, "of", len(others))
				return bestNotSlow
			}
		}
		c := at.profile.Chains[i]
		did := e.measureWay(s.ctx, s, c)
		if s.ctx.Err() != nil {
			return bestDone
		}
		e.checked(s, network, at.profile.Chains, i, did)
		if i != at.index {
			if s.bestTried == nil {
				s.bestTried = map[string]time.Time{}
			}
			s.bestTried[network+" "+c.Digest()] = time.Now()
		}
		if did.err != nil {
			e.log.Debug("a way could not be measured", "chain", i, "err", did.err)
			continue
		}
		answered++
		if i == at.index {
			own.took = did.took
			continue
		}
		e.log.Debug("a way was measured", "chain", i, "took", did.took.Round(time.Millisecond).String(), "in use took", own.took.Round(time.Millisecond).String(), "carries", did.proof.said())
		if !did.proof.counts() || !fasterThan(did, own.took, chainRTT(e.out.active())) {
			continue // not known to carry more than its first bytes, or not faster
		}
		if c.Peer() != at.profile.Chains[at.index].Peer() {
			if fastest.index < 0 || did.took < fastest.took {
				fastest = measured{index: i, took: did.took}
			}
			continue // the session cannot go on over it
		}
		e.log.Info("a way that carries is faster than the one in use: it is taken, and those after it are not measured", "chain", i, "took", did.took.Round(time.Millisecond).String(),
			"in use", at.index, "in use took", own.took.Round(time.Millisecond).String(), "measured", k, "of", len(others))
		x, err := e.addWay(s, at, i, s.settings.Ways.Kind() == config.WaysSplit)
		if err != nil {
			e.log.Debug("the faster way could not carry the session", "chain", i, "err", err)
			continue
		}
		if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: i, chain: x.ch, why: "it answers sooner"}); err != nil {
			e.log.Debug("the faster way was not taken", "chain", i, "err", err)
			return bestNotSlow
		}
		e.remember(at, i)
		return bestDone
	}
	e.log.Info("the ways measured", "ways", len(others)+1, "answered", answered,
		"in use", at.index, "in use took", own.took.Round(time.Millisecond).String())
	if fastest.index >= 0 {
		e.remember(at, fastest.index)
		e.log.Info("a way to another server is faster: it is tried first the next time", "chain", fastest.index, "took", fastest.took.Round(time.Millisecond).String())
	}
	return bestDone
}

// offDNS takes the session off the way over DNS in use: the other ways
// are tried, each with one connection, in exitOrder, quickDNS of them at once at
// the most and each quickAfter after the one before, and the first that answers takes
// the session over, the others being let be. One of the same server carries
// the session too and takes it over, nothing open through the tunnel lost;
// one of another server, or one that cannot carry the session beside,
// takes the place of the chain in use, and what is open through the tunnel
// is lost, as when connecting again.
func (e *Engine) offDNS(s *session, at lookReply) int {
	order := e.exitOrder(e.netNow(), at.profile.Chains, at.index, time.Now())
	if len(order) == 0 {
		return bestOnDNS
	}
	if e.busy.Load() {
		return bestBusyNow
	}
	ctx, stop := context.WithCancelCause(s.ctx)
	took, under := make(chan bool), 0
	defer func() {
		stop(errAnotherTook)
		for range under {
			<-took
		}
	}()
	next := time.NewTimer(0)
	defer next.Stop()
	for left := order; len(left) > 0 || under > 0; {
		var due <-chan time.Time
		if len(left) > 0 && under < knob(&quickDNS) {
			due = next.C
		}
		select {
		case <-due:
			i := left[0]
			left = left[1:]
			under++
			next.Reset(knob(&quickAfter))
			go func() { took <- e.offDNSTo(ctx, s, at, i) }()
		case ok := <-took:
			if under--; ok {
				return bestDone
			}
		case <-ctx.Done():
			return bestDone
		}
	}
	e.log.Info("no way not over DNS answered: the way over DNS carries the session", "tried", len(order))
	return bestOnDNS
}

// offDNSTo tries chain i to take the session off the way over DNS in use, until ctx, one of
// the session's, is done, and reports whether it took it.
func (e *Engine) offDNSTo(ctx context.Context, s *session, at lookReply, i int) bool {
	const why = "a way not over DNS answers"
	same := at.profile.Chains[i].Peer() == at.profile.Chains[at.index].Peer()
	if little, _ := e.carriesLittle(e.netNow(), at.profile.Chains, at.profile.Chains[i], time.Now()); little && !e.proveLittle(ctx, s, at, i) {
		return false
	}
	if same {
		x, err := e.addWayAs(ctx, s, at, i, addWay{split: s.settings.Ways.Kind() == config.WaysSplit, within: knob(&bestBuild), most: knob(&provesMost), counted: true, taken: true, answered: true})
		switch {
		case errors.Is(err, errAnotherTook):
			return false
		case err == nil:
			if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: i, chain: x.ch, why: why}); err != nil {
				e.log.Debug("the way not over DNS was not taken", "chain", i, "err", err)
				return false
			}
			e.remember(at, i)
			return true
		case !errors.Is(err, errNotShared):
			e.log.Info("a way not over DNS did not answer", "chain", at.profile.Chains[i].Stages(), "err", err)
			return false
		}
	}
	ch, err := e.buildWay(ctx, s, at, i)
	if ctx.Err() != nil {
		e.shut(ch)
		return false
	}
	if err != nil {
		e.log.Info("a way not over DNS did not answer", "chain", at.profile.Chains[i].Stages(), "err", err)
		return false
	}
	if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: i, chain: ch, why: why + "; what was open is closed"}); err != nil {
		e.log.Debug("the way not over DNS was not taken", "chain", i, "err", err)
		return false
	}
	e.remember(at, i)
	return true
}

// proveLittle tries chain i, of a kind that carried little on the network
// (small.go), on its own, with a session of its own, the session in use
// over DNS left as it is: its way is filled by the server (prove), over one
// connection. It reports whether all of it came within proveFor: then the
// kind carries again, and takes the session as any way would. One that is
// choked while the way over DNS answers carries little still.
func (e *Engine) proveLittle(ctx context.Context, s *session, at lookReply, i int) bool {
	c := at.profile.Chains[i]
	network := e.netNow()
	e.log.Info("a kind of way that carried little here is tried on its own, the session left on DNS", "chain", c.Stages())
	pctx, cancel := context.WithTimeout(ctx, proveFor)
	defer cancel()
	did := e.measureWay(pctx, s, c)
	switch {
	case ctx.Err() != nil:
		return false
	case did.proof.health == healthy:
		e.noteProven(network, c, time.Now())
		e.log.Info("the kind of way carries again: it takes the session, on trial until it has carried enough", "chain", c.Stages(),
			"enough", trialCarried, "for", trialTime.String())
		return true
	case errors.Is(did.err, errChoked):
		e.checked(s, network, at.profile.Chains, i, did)
		e.log.Info("the kind of way still carries little here: the way over DNS keeps the session", append([]any{"chain", c.Stages()}, did.proof.attrs()...)...)
		return false
	}
	e.log.Info("a way not over DNS did not answer, or did not show that it carries", append([]any{"chain", c.Stages(), "err", did.err}, did.proof.attrs()...)...)
	return false
}

// buildWay builds chain i of the session's profile on its own, as
// connecting does, and sees that it carries traffic.
func (e *Engine) buildWay(ctx context.Context, s *session, at lookReply, i int) (*chain.Chain, error) {
	network := e.Status().Network
	if e.steady.kindRests(network, at.profile.Chains[i], time.Now()) {
		e.steady.triedResting(network, at.profile.Chains[i], time.Now())
	}
	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	c := e.resolversFor(ctx, s, i, network)
	env := e.envFor(s, at.settings, at.profile.Chains[i], at.settings.Ways.Kind() == config.WaysSplit)
	env.Beside = !e.takenShort(network, at.profile.Chains[i])
	fresh := e.freshShort(network, at.profile.Chains[i])
	ch, err := chain.Build(ctx, e.cfg.Registry, env, c)
	if err != nil {
		return nil, err
	}
	e.noteTakes(at.profile.Chains[i], ch)
	did, err := e.probeAndProve(ctx, ch, at.settings.Health.Targets, nil)
	if fresh && ctx.Err() == nil && !e.shortsDo(network, at.profile.Chains[i], ch, did, false) {
		err = errShortsToo
	}
	if err != nil {
		ch.Close()
		return nil, err
	}
	inherit(ctx, ch)
	return ch, nil
}

// fasterThan reports whether a way that was measured is faster by enough than the one in
// use, which took own to be built, and answers as rtt says now. Where it could not be
// built, own being 0, how soon each answers tells.
func fasterThan(did attempt, own, rtt time.Duration) bool {
	if own <= 0 {
		return did.rtt > 0 && fasterBy(did.rtt, rtt)
	}
	return fasterBy(did.took, own)
}

// fasterBy reports whether a way that took took is faster by enough than
// one that took own.
func fasterBy(took, own time.Duration) bool {
	return float64(took) <= fasterShare*float64(own) && own-took >= fasterMargin
}

// measureWay builds a chain alone, with a session of its own, sees whether
// it carries more than its first bytes (prove), and closes it: how long it
// took to be built. The way in use is measured the same way. One that went
// silent is choked only where the way in use answered meanwhile
// (surelyChoked); else nothing is known of it.
func (e *Engine) measureWay(ctx context.Context, s *session, c config.Chain) attempt {
	return e.measureWith(ctx, s, c, e.envAlone(c))
}

// measureWith is measureWay, the chain built with env.
func (e *Engine) measureWith(ctx context.Context, s *session, c config.Chain, env transport.Env) attempt {
	bctx, cancel := context.WithTimeout(ctx, knob(&bestBuild))
	defer cancel()
	start, steps := time.Now(), phase.New()
	ch, err := chain.Build(phase.With(bctx, steps), e.cfg.Registry, env, c)
	if err != nil {
		return attempt{took: time.Since(start), err: err, phases: steps.Milliseconds()}
	}
	defer ch.Close()
	e.noteTakes(c, ch)
	quiet(ch, true)
	steps.Mark(phase.Up)
	did := attempt{took: time.Since(start), phases: steps.Milliseconds()}
	if c.BeginsWithOwn() {
		did.shown = shownOf(ch) // which of what was written for the network it was made behind
	}
	did.proof = prove(ctx, ch, knob(&provesMost), nil)
	did.rtt = chainRTT(ch)
	if did.proof.health == choked {
		if e.surelyChoked(ctx, s, ch, did.proof) && !e.helloStopped(e.netNow(), c, shownOf(ch)) {
			did.err = errChoked
		} else {
			did.proof.health = healthUnknown
		}
	}
	return did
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
