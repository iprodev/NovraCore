// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Several ways at once. A Novra server's session can be carried by several
// of its ways together (the session package): the chains of the profile
// that reach the same server for the same user share one session, each
// adding its way to it. While connected, the engine keeps, beside the
// chain it chose, as many more of those chains as settings.ways asks: in
// standby they keep their ways up and take the session's bytes the moment
// the chosen way stops; split, the bytes go over all of them. When the
// chosen chain's own way is down while another's carries the session,
// that other takes its place.
//
// A way is kept ready only once the chosen one has held a while
// (readyAfter), with one connection, and of another kind than the chosen
// one's where one held on the network, or was not tried there yet: where a
// network stops a kind of way, it stops every way of it, and only so does
// the engine learn which other kinds hold. Never a way of a kind that
// rests, nor one over DNS; and none new while the network is unsteady
// (steady.go). The chosen chain's further connections (settings.ways.lanes)
// are opened once it has held as long. Where the chosen kind of way does
// not hold, the session moves (steady.go, order.go).
//
// Where every way of the session goes silent together, a way may have been
// stopped, or the line may be stalling, as some do for seconds every few
// minutes. A way of another kind made beside them tells which (trial): if
// it answers while they stay silent, they were stopped, and the session
// moves to it at once; if it is not made either, the line stalls, nothing
// is counted, and the ways are waited for. A way over DNS is made beside
// that one, a little later: where no other answers and DNS does, the
// session moves to it.

// How the ways are kept, and how soon things are done about them.
var (
	waysEvery    = time.Second      // how often the ways are looked at
	promoteAfter = 3 * time.Second  // the chosen way down this long: another takes its place
	extraDown    = 10 * time.Second // another way down this long is let go
	extraRest    = 30 * time.Second // a way that could not be added is not tried again for this long, twice as long each time after
	extraRestMax = 10 * time.Minute
	moveBuild    = 15 * time.Second // the longest a way to move to may take to be built
	// readyAfter is how long the chosen chain carries the session before
	// a way is kept ready beside it: between the two, at random.
	readyAfter = [2]time.Duration{50 * time.Second, 70 * time.Second}
	// Every way of the session silent trialAfter: a way of another kind
	// is made beside them, within trialBuild; once it is, they have
	// trialGrace to answer. After a trial, none for trialAgain.
	trialAfter = 4 * time.Second
	trialBuild = 10 * time.Second
	// trialBuildDNS is trialBuild for a way over DNS, built through
	// resolvers, a handshake of several round trips over them.
	trialBuildDNS = 30 * time.Second
	// trialBeside is how long the way of another kind has before the one
	// over DNS is made beside it, where the first has not failed sooner.
	trialBeside = 3 * time.Second
	trialGrace  = time.Second
	// trialGraceDNS is trialGrace for one over DNS, from when it is up: a
	// line that stalled lets its fresh queries through at once, while what
	// a TCP connection sent waits for the system to send it again, some
	// seconds later.
	trialGraceDNS = 6 * time.Second
	trialAgain    = 20 * time.Second
)

// errNotShared is why a chain cannot carry the session of another.
var errNotShared = errors.New("engine: this chain's session cannot be carried by several ways")

// extra is a chain kept beside the chosen one, carrying its session.
type extra struct {
	ch    *chain.Chain
	index int
	down  time.Time // when its way went down; zero while up
	made  time.Time // when it was up
}

func readyWait() time.Duration {
	lo, hi := readyAfter[0], readyAfter[1]
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)))
}

// keepWays keeps the other ways of the session for as long as the engine
// is connected, and lets them go when it is not.
func (e *Engine) keepWays(s *session) {
	defer s.work.Done()
	wait := readyWait()
	tick := time.NewTicker(waysEvery)
	defer tick.Stop()
	var (
		extras []*extra
		// resting are the chains not to be added before a time, and
		// failed how often each could not be added in a row.
		resting     = map[int]time.Time{}
		failed      = map[int]int{}
		chosenDown  time.Time
		shown       []string
		lastPromote time.Time
		wasGuarded  bool
		// laned is the chosen chain last given its further connections,
		// lanesGiven whether one was; trialNot, when the next trial may
		// be made.
		laned      *chain.Chain
		lanesGiven bool
		trialNot   time.Time
	)
	rest := func(i int, now time.Time) {
		resting[i] = now.Add(min(knob(&extraRest)<<min(failed[i], 5), extraRestMax))
		failed[i]++
	}
	letGo := func(x *extra, why string) {
		e.log.Info("another way no longer carries the session", "chain", x.ch.String(), "why", why)
		x.ch.Close()
		extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x })
	}
	defer func() {
		for _, x := range extras {
			x.ch.Close()
		}
		e.showExtras(nil)
		e.setGuarded(false)
	}()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		case <-s.waysPoke:
		}
		look := make(chan lookReply, 1)
		if err := e.send(s.ctx, command{look: look}); err != nil {
			return
		}
		at := <-look
		if at.err != nil || at.gen != s.gen {
			// Connecting again: the ways kept carry the session in
			// the meantime, and the chain chosen next takes it up.
			chosenDown = time.Time{}
			continue
		}
		network := e.netNow()
		chosen := e.out.active()
		if chosen == nil {
			continue
		}
		ways := at.settings.Ways
		want := ways.Count() - 1
		chosenChain := at.profile.Chains[at.index]
		peer := chosenChain.Peer()
		now := time.Now()
		if peer == "" || !shares(chosen) {
			want = 0
		}
		// Where ways keep being lost, no new way is kept ready until the
		// network is calm again: each would be one more connection lost.
		guarded := e.steady.unsteady(network, now)
		if guarded != wasGuarded {
			wasGuarded = guarded
			e.setGuarded(guarded)
			if guarded {
				e.log.Info("ways keep being lost on this network: no new way is kept ready until it is calm")
			} else {
				e.log.Info("the network has been calm a while: a way is kept ready again")
			}
		}

		// The chosen chain's further connections, once its way held a
		// while; at once for a chain that takes the place of one that had
		// them, its streams on them waiting for a way.
		if chosen != laned && (lanesGiven || heldNow(chosen, now)) {
			laned = chosen
			if n := ways.LaneCount(); n > 1 {
				setLanes(chosen, n)
				lanesGiven = true
			}
		}
		// Every way of the session silent: the line may be stalling.
		silence := silenceOf(chosen)
		if silence >= time.Second {
			e.stalledAt.Store(now.UnixNano())
		}

		// The ways kept: those down too long, of another server, of a
		// kind that does not hold, or more than wanted, go; none for
		// being silent while every way is.
		for _, x := range slices.Clone(extras) {
			switch {
			case x.index >= len(at.profile.Chains) || at.profile.Chains[x.index].Peer() != peer:
				letGo(x, "it reaches another server")
			case at.profile.Chains[x.index].Off:
				letGo(x, "the profile no longer has it")
			case e.steady.shaky(network, at.profile.Chains[x.index], now) || e.steady.kindRests(network, at.profile.Chains[x.index], now):
				letGo(x, "its ways do not hold on this network")
				resting[x.index] = now.Add(steadyWindow)
			case standing(x.ch):
				x.down = time.Time{}
			case silence > 0:
				x.down = time.Time{}
			case x.down.IsZero():
				x.down = now
			case now.Sub(x.down) >= extraDown:
				letGo(x, "its way is down")
				rest(x.index, now)
			}
		}
		for len(extras) > want {
			letGo(extras[len(extras)-1], "fewer ways are asked for")
		}

		// The chosen kind of way does not hold on this network: the
		// session moves to another kind, at once, nothing open through
		// the tunnel lost, and the chosen chain makes its way no more.
		leave := e.steady.leave(network, chosenChain, now)
		var order []int
		if leave {
			order = slices.DeleteFunc(e.moveOrder(network, at.profile.Chains, at.index, now), func(i int) bool {
				t, ok := resting[i]
				return ok && now.Before(t)
			})
		}
		switch {
		case leave && len(order) == 0:
			// Nothing else to go to: said so.
			e.setSteadiness(SteadyNot)
		case !leave && e.steady.rests(network, at.profile.Chains, now):
			e.setSteadiness(SteadyMoved)
		case !leave:
			e.setSteadiness("")
		}
		if leave && len(order) > 0 {
			quiet(chosen, true)
			i := order[0]
			var x *extra
			for _, k := range extras {
				if k.index == i && standing(k.ch) {
					x = k
				}
			}
			if x == nil {
				var err error
				x, err = e.addWayWithin(s, at, i, ways.Kind() == config.WaysSplit, moveBuild)
				if err != nil {
					e.log.Info("a way to move to could not be made; the next is tried", "chain", at.profile.Chains[i].Stages(), "err", err)
					rest(i, now)
					continue
				}
				extras = append(extras, x)
			}
			why := "the ways it was on do not hold on this network"
			if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: i, chain: x.ch, why: why}); err == nil {
				extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x })
				chosenDown, lastPromote = time.Time{}, now
				e.forcedAt.Store(now.UnixNano())
				delete(failed, i)
				e.remember(at, i)
				e.setSteadiness(SteadyMoved)
			}
			continue
		}

		// A way not over DNS, its way up, takes the place of a chosen
		// way over DNS at once; what was kept is looked at again the
		// next time round. Not one of a kind that carries little here
		// (small.go): that is let go, and takes the session only once
		// it is found to carry again (proveLittle).
		if chosenChain.OverDNS() {
			extras = slices.DeleteFunc(extras, func(x *extra) bool {
				if x.index >= len(at.profile.Chains) {
					return false
				}
				if little, _ := e.carriesLittle(network, at.profile.Chains, at.profile.Chains[x.index], now); little {
					e.log.Info("another way no longer carries the session", "chain", x.ch.String(), "why", "its kind carries little on this network")
					x.ch.Close()
					return true
				}
				return false
			})
		}
		if chosenChain.OverDNS() && now.Sub(lastPromote) >= promoteAfter {
			moved := false
			for _, x := range extras {
				if x.index >= len(at.profile.Chains) || at.profile.Chains[x.index].OverDNS() || !standing(x.ch) {
					continue
				}
				if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: x.index, chain: x.ch, why: "a way not over DNS carries the session"}); err == nil {
					extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x })
					chosenDown, lastPromote, moved = time.Time{}, now, true
				}
				break
			}
			if moved {
				continue
			}
		}

		// The chosen way down while another carries the session: that
		// other takes its place.
		switch {
		case standing(chosen):
			chosenDown = time.Time{}
		case chosenDown.IsZero():
			chosenDown = now
		case now.Sub(chosenDown) >= promoteAfter && now.Sub(lastPromote) >= promoteAfter:
			// One not over DNS first.
			byDNS := slices.Clone(extras)
			slices.SortStableFunc(byDNS, func(a, b *extra) int {
				return cmp.Compare(e.overDNS(at, a), e.overDNS(at, b))
			})
			for _, x := range byDNS {
				if !standing(x.ch) {
					continue
				}
				// Down having brought little, while another answers:
				// its kind carries little here (small.go).
				if own, ok := ownOf(chosen); ok && !chosenChain.OverDNS() && !s.carriedBig.Load() {
					if need, _ := e.mustCarry(network, at.profile.Chains, chosenChain, now); own.Received < need {
						e.noteCarried(network, at.profile.Chains, chosenChain, false, now)
					}
				}
				if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: x.index, chain: x.ch, why: "its way is down; another way carries the session"}); err == nil {
					extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x })
					resting[at.index] = now
					chosenDown, lastPromote = time.Time{}, now
					e.forcedAt.Store(now.UnixNano())
					e.steady.lost(network, now)
				}
				break
			}
		}

		// Every way silent a while: a way of another kind tells a way
		// that is stopped from a line that stalls.
		if silence >= trialAfter && !now.Before(trialNot) && peer != "" && shares(chosen) {
			var moved bool
			extras, moved = e.trial(s, at, chosen, extras, network, want, silence)
			if moved {
				// The way moved to goes silent in its turn, if it does,
				// before the next.
				chosenDown, lastPromote, trialNot = time.Time{}, time.Now(), time.Time{}
			} else {
				trialNot = time.Now().Add(trialAgain)
			}
			continue
		}

		// A way kept ready, once the chosen chain has carried the session
		// a while; none new while the network is unsteady. One at once,
		// whatever the network, where the check of the connection got no
		// answer while its ways answer and none is kept.
		// Off a way over DNS, the others are tried one at a time by the
		// look for a faster way (best.go).
		need := s.needWay.Swap(false) && !slices.ContainsFunc(extras, func(x *extra) bool { return standing(x.ch) })
		for (len(extras) < want && !guarded && !chosenChain.OverDNS() && now.Sub(at.since) >= wait) || need {
			need = false
			i := e.nextWay(at, ways.Kind(), extras, resting, now)
			if i < 0 {
				break
			}
			x, err := e.addWay(s, at, i, ways.Kind() == config.WaysSplit)
			if err != nil {
				e.log.Info("another way could not carry the session; tried again later", "chain", at.profile.Chains[i].Stages(), "err", err)
				rest(i, now)
				continue
			}
			delete(failed, i)
			e.log.Info("another way carries the session too", "chain", x.ch.String(), "mode", ways.Kind())
			extras = append(extras, x)
		}

		names := make([]string, 0, len(extras))
		for _, x := range extras {
			names = append(names, x.ch.String())
		}
		if !slices.Equal(names, shown) {
			shown = names
			e.showExtras(names)
		}
	}
}

// trial makes, every way of the session having been silent for silence,
// a way beside them of another kind (trialOrder), to tell a way that is
// stopped from a line that stalls, and one over DNS a little after it
// (makeTrial). If either answers while they stay silent, they were stopped:
// each is counted so, as one lost young where it was, and the session moves
// to the new way at once. If none is made, or the silent ways answer
// meanwhile, the line stalled, and nothing is counted.
// It returns the ways kept beside the chosen one from then, and whether
// the session moved.
func (e *Engine) trial(s *session, at lookReply, chosen *chain.Chain, extras []*extra, network string, want int, silence time.Duration) ([]*extra, bool) {
	chains := at.profile.Chains
	type silentWay struct {
		ch    *chain.Chain
		index int
		own   transport.OwnWay
		x     *extra
	}
	var silent []silentWay
	var pairs []string
	add := func(ch *chain.Chain, index int, x *extra) {
		own, ok := ownOf(ch)
		if !ok || own.Silent == 0 || index >= len(chains) {
			return
		}
		silent = append(silent, silentWay{ch, index, own, x})
		if k := e.steady.key(chains[index]); k != "" {
			pairs = append(pairs, k+" "+kindOf(chains[index]))
		}
	}
	add(chosen, at.index, nil)
	for _, x := range extras {
		add(x.ch, x.index, x)
	}
	order := e.trialOrder(network, chains, at.index, pairs, time.Now())
	if len(silent) == 0 || len(order) == 0 {
		return extras, false
	}
	e.log.Info("every way of the session has been silent a while: a way of another kind is made beside them, to tell a way that is stopped from a line that stalls",
		"silent for", silence.Round(100*time.Millisecond).String(), "chain", chains[order[0]].Stages())
	// The silent ways are not made again meanwhile: given up once the new
	// one answers, they were stopped.
	for _, w := range silent {
		quiet(w.ch, true)
	}
	stalls := func() {
		for _, w := range silent {
			quiet(w.ch, false)
		}
	}
	// A silent way answered: the same way, the line having stalled.
	answered := func() bool {
		for _, w := range silent {
			if own, ok := ownOf(w.ch); ok && own.Made.Equal(w.own.Made) && own.Silent == 0 && own.Heard.After(w.own.Heard) {
				return true
			}
		}
		return false
	}
	// Every silent way given up already, as stopped, while the new one
	// answered: no need to wait.
	gone := func() bool {
		for _, w := range silent {
			if own, ok := ownOf(w.ch); ok && own.Made.Equal(w.own.Made) {
				return false
			}
		}
		return true
	}
	x, err := e.makeTrial(s, at, order, answered)
	if err != nil {
		e.log.Info("no way made beside them answered either: the line stalls; nothing is counted, and the ways are waited for", "err", err)
		stalls()
		return extras, false
	}
	i := x.index
	end := time.Now().Add(trialGrace)
	if up := x.made.Add(trialGraceDNS); chains[i].OverDNS() && up.After(end) {
		end = up
	}
	for !answered() && !gone() && time.Now().Before(end) {
		select {
		case <-s.ctx.Done():
			x.ch.Close()
			stalls()
			return extras, false
		case <-time.After(100 * time.Millisecond):
		}
	}
	if answered() || !standing(x.ch) {
		e.log.Info("the silent ways answer again: the line stalled; nothing is counted")
		stalls()
		if len(extras) < want && !chains[i].OverDNS() && standing(x.ch) {
			return append(extras, x), false
		}
		x.ch.Close()
		return extras, false
	}
	// Stopped: counted so, and the session moves to the way that answers.
	now := time.Now()
	for _, w := range silent {
		c := chains[w.index]
		if r, ok := e.steady.cut(network, c, w.own, now); ok {
			e.saidRested(r)
		}
		if w.own.Heard.Sub(w.own.Made) < transport.YoungFor {
			e.note(network, c, lostYoung, now)
		}
		// One that carried little since it was taken, stopped while
		// another answered, carries little here (small.go). Where only
		// DNS answered, one lost before it carried as much as one on
		// trial must does not hold here, however it began: taken again,
		// it would leave the session waiting again.
		short := w.own.Received < trialCarried && w.own.Heard.Sub(w.own.Made) < trialTime
		if w.x == nil && !c.OverDNS() && (!s.carriedBig.Load() || chains[i].OverDNS() && short) {
			e.noteCarried(network, chains, c, false, now)
		}
		if w.x == nil && chains[i].OverDNS() && short {
			if r, ok := e.steady.stoppedByDNS(network, c, now); ok {
				e.saidRested(r)
			}
		}
		if w.x != nil {
			e.log.Info("another way no longer carries the session", "chain", w.ch.String(), "why", "it went silent while a way of another kind answers")
			w.ch.Close()
			extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == w.x })
		}
	}
	why := "every way it was on went silent while a way of another kind answers"
	if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: i, chain: x.ch, why: why}); err != nil {
		return extras, false
	}
	e.forcedAt.Store(now.UnixNano())
	e.remember(at, i)
	return extras, true
}

// makeTrial makes the ways a trial takes, in order: the first of it, and
// where that is not over DNS, the first over DNS beside it once it has
// failed, or had trialBeside alone. The first answers for the session if it
// is up within trialBuild, its wait for the cap on connections counted; the
// one over DNS, if it is not. It ends without one when neither is made, or
// once over says that the silent ways answer again.
func (e *Engine) makeTrial(s *session, at lookReply, order []int, over func() bool) (*extra, error) {
	split := at.settings.Ways.Kind() == config.WaysSplit
	chains := at.profile.Chains
	first, dns := order[0], -1
	if k := slices.IndexFunc(order, func(i int) bool { return chains[i].OverDNS() }); k == 0 {
		return e.addWayCounted(s.ctx, s, at, first, split, trialBuildDNS, false)
	} else if k > 0 {
		dns = order[k]
	} else {
		return e.addWayCounted(s.ctx, s, at, first, split, trialBuild, false)
	}
	type made struct {
		x   *extra
		i   int
		err error
	}
	ctx, cancel := context.WithCancel(s.ctx)
	results := make(chan made, 2)
	running := 0
	start := func(i int, d time.Duration) {
		running++
		go func() {
			x, err := e.addWayCounted(ctx, s, at, i, split, d, false)
			results <- made{x, i, err}
		}()
	}
	// What is not taken is let go once it is made, or has failed.
	defer func() {
		cancel()
		if running > 0 {
			s.work.Add(1)
			go func(left int) {
				defer s.work.Done()
				for range left {
					if m := <-results; m.x != nil {
						m.x.ch.Close()
					}
				}
			}(running)
		}
	}()
	start(first, trialBuild)
	beside, late := time.NewTimer(trialBeside), time.NewTimer(trialBuild)
	defer beside.Stop()
	defer late.Stop()
	look := time.NewTicker(250 * time.Millisecond)
	defer look.Stop()
	var overDNS *extra
	var errs []error
	waiting, begun := true, false // for the first; the one over DNS
	for {
		select {
		case <-beside.C:
			if !begun {
				begun = true
				start(dns, trialBuildDNS)
			}
		case <-late.C:
			waiting = false
		case <-look.C:
			if over() {
				if overDNS != nil {
					overDNS.ch.Close()
				}
				return nil, errors.New("the silent ways answer again")
			}
		case m := <-results:
			running--
			switch {
			case m.err != nil:
				errs = append(errs, m.err)
				if m.i == first {
					waiting = false
					if !begun {
						begun = true
						start(dns, trialBuildDNS)
					}
				}
			case m.i == dns:
				overDNS = m.x
				e.log.Info("a way over DNS answers beside the silent ways", "chain", m.x.ch.String())
			default:
				if overDNS != nil {
					overDNS.ch.Close()
				}
				return m.x, nil
			}
		case <-s.ctx.Done():
			if overDNS != nil {
				overDNS.ch.Close()
			}
			return nil, s.ctx.Err()
		}
		switch {
		case waiting:
		case overDNS != nil:
			return overDNS, nil
		case begun && running == 0:
			return nil, errors.Join(errs...)
		}
	}
}

// remember notes chain i of the profile at as the one to try first on the
// network.
func (e *Engine) remember(at lookReply, i int) {
	if e.cfg.Memory == nil {
		return
	}
	if err := e.cfg.Memory.Remember(at.profile.ID, e.netNow(), at.profile.Chains[i].Digest()); err != nil {
		e.log.Debug("the way moved to could not be noted", "err", err)
	}
}

// overDNS says, as a number to sort by, whether the chain kept as x is
// over DNS: 1 if it is.
func (e *Engine) overDNS(at lookReply, x *extra) int {
	if x.index < len(at.profile.Chains) && at.profile.Chains[x.index].OverDNS() {
		return 1
	}
	return 0
}

// renewal is what the engine asks of its sessions' ways' connections
// where they are renewed (a variable for tests).
var renewal = transport.DefaultRenewal

// renewalOf is the renewal the settings ask for.
func renewalOf(w config.WaysSettings) transport.Renewal {
	if !w.Renews() {
		return transport.Renewal{}
	}
	return renewal
}

// envFor is what chain c of session s is built with: one connection to its
// server, the chosen chain being given more once it held (keepWays); the
// cap on new connections, paid if the first was waited for already
// (waitCap); and its ways told of.
func (e *Engine) envFor(s *session, settings config.Settings, c config.Chain, split, paid bool) transport.Env {
	return transport.Env{Logger: e.log, Keep: s.keep.Load(), Split: split, Renew: renewalOf(settings.Ways), Lanes: 1,
		Ways: e.wayNews(s, c), HeldAfter: heldAfter, Pace: e.paceOf(c, paid),
		Web: e.web(), RTC: e.rtc(), Names: e.names, CDN: e.cdnAddresses, System: e.systemResolvers}
}

// addWay builds chain i to carry the session too: its session stage finds
// the session the chosen chain shares and adds its own way to it.
func (e *Engine) addWay(s *session, at lookReply, i int, split bool) (*extra, error) {
	return e.addWayWithin(s, at, i, split, buildTimeout)
}

// addWayWithin is addWay, the chain built within d.
func (e *Engine) addWayWithin(s *session, at lookReply, i int, split bool, d time.Duration) (*extra, error) {
	return e.addWayCounted(s.ctx, s, at, i, split, d, true)
}

// addWayCounted is addWayWithin, until ctx, one of the session's, is done;
// counted, a chain that fails counts against it (fresh.go).
func (e *Engine) addWayCounted(ctx context.Context, s *session, at lookReply, i int, split bool, d time.Duration, counted bool) (*extra, error) {
	profiled := at.profile.Chains[i]
	if err := e.waitCap(ctx, profiled); err != nil {
		return nil, err
	}
	network := e.Status().Network
	if e.steady.kindRests(network, profiled, time.Now()) {
		e.steady.triedResting(network, profiled, time.Now())
	}
	outer := ctx
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	c := e.resolversFor(ctx, s, i, network)
	ch, err := chain.Build(ctx, e.cfg.Registry, e.envFor(s, at.settings, profiled, split, true), c)
	if err != nil {
		if outer.Err() == nil && counted {
			e.noteRace(network, at.profile.Chains, -1, []failureOf{{i, err}}, time.Now())
		}
		return nil, err
	}
	e.note(network, profiled, connectedOnce, time.Now())
	e.noteDNS(s, i, c, ch, network)
	if !shares(ch) || !standing(ch) {
		ch.Close()
		return nil, errNotShared
	}
	inherit(ctx, ch)
	return &extra{ch: ch, index: i, made: time.Now()}, nil
}

// standing reports whether a chain's own way is up, as far as its stages
// can tell.
func standing(ch *chain.Chain) bool {
	for _, st := range ch.Stages() {
		if s, ok := st.(transport.Standing); ok && !s.Standing() {
			return false
		}
	}
	return true
}

// shares reports whether a chain's session can be carried by other ways.
func shares(ch *chain.Chain) bool {
	for _, st := range ch.Stages() {
		if s, ok := st.(transport.Standing); ok && s.Shares() {
			return true
		}
	}
	return false
}

// hearing is the stage of ch that can say how its session's ways answer,
// nil for none.
func hearing(ch *chain.Chain) transport.Hearing {
	if ch == nil {
		return nil
	}
	for _, st := range ch.Stages() {
		if h, ok := st.(transport.Hearing); ok {
			return h
		}
	}
	return nil
}

// silenceOf is how long every way of ch's session has been silent
// together (transport.Hearing): 0 while one answers.
func silenceOf(ch *chain.Chain) time.Duration {
	if h := hearing(ch); h != nil {
		return h.Silence()
	}
	return 0
}

// ownOf is ch's own way in its session.
func ownOf(ch *chain.Chain) (transport.OwnWay, bool) {
	if h := hearing(ch); h != nil {
		return h.Own()
	}
	return transport.OwnWay{}, false
}

// heardOf is when a word last came on any way of ch's session; zero where
// that cannot be told.
func heardOf(ch *chain.Chain) time.Time {
	if h := hearing(ch); h != nil {
		return h.Heard()
	}
	return time.Time{}
}

// quiet has ch's stages make their ways again no more, on: the engine is
// leaving it, or trying a way beside it; or again, off.
func quiet(ch *chain.Chain, on bool) {
	if ch == nil {
		return
	}
	for _, st := range ch.Stages() {
		if q, ok := st.(transport.Quieter); ok {
			q.Quiet(on)
		}
	}
}

// heldNow reports whether ch's own way has been up for heldAfter and
// answers: it held.
func heldNow(ch *chain.Chain, now time.Time) bool {
	own, ok := ownOf(ch)
	return ok && now.Sub(own.Made) >= heldAfter && own.Silent == 0 && now.Sub(own.Heard) < 15*time.Second
}

// setLanes asks ch's stages for n connections to their server.
func setLanes(ch *chain.Chain, n int) {
	for _, st := range ch.Stages() {
		if l, ok := st.(transport.Laned); ok {
			l.SetLanes(n)
		}
	}
}

// showExtras puts the other ways in the status.
func (e *Engine) showExtras(names []string) {
	e.mu.Lock()
	e.status.Extra = names
	e.mu.Unlock()
	e.publishStatus()
}

// active is the chain dials go through, nil while there is none.
func (o *outbound) active() *chain.Chain {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.chain
}
