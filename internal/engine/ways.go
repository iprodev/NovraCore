// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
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
// A way is kept ready from a few seconds after the chosen one carries the
// session (readyAfter), with one connection, and of another family than the
// chosen one's where there is one (familyOf, nextWay): what stops a kind of
// way over QUIC, or loses its packets, mostly does so to the others over
// QUIC. Of another kind, and to another address, so that one answers when
// the other does not; and only so does the engine learn which other kinds
// hold. It is filled as it is made (prove.go): one the network stops after
// its first packets is not kept. Never a way of a kind that rests, nor one
// over DNS. The chosen chain's further connections (settings.ways.lanes)
// are opened once it has held (heldAfter). Where the chosen kind of way
// does not hold, the session moves (steady.go, order.go).
//
// A way may go silent for the network having stopped its one connection, for
// the network stopping its kind of way, or for the line stalling, as some
// do for seconds every few minutes. The session's stage finds out the
// first: it makes the same way again beside the silent one, and the session
// goes on over that once it answers (session's choked). Where that does not
// answer either, and nothing comes on any way for trialAfter, a way of
// another kind is made beside them (trial): if it answers while they stay
// silent, they were stopped, and the session moves to it at once; if not, the line
// stalls, nothing is counted, and the ways are waited for. One connection
// is made so at a time, in the whole session (session.trial). One over DNS is
// made beside them all by then, for the session to go on over (beside.go).

// How the ways are kept, and how soon things are done about them.
var (
	waysEvery    = time.Second      // how often the ways are looked at
	promoteAfter = 3 * time.Second  // the chosen way down this long: another takes its place
	extraDown    = 10 * time.Second // another way down this long is let go
	extraRest    = 30 * time.Second // a way that could not be added is not tried again for this long, twice as long each time after
	extraRestMax = 10 * time.Minute
	moveBuild    = 8 * time.Second // the longest a way to move to may take to be built
	// readyAfter is how long the chosen chain carries the session before
	// a way is kept ready beside it: between the two, at random.
	readyAfter = [2]time.Duration{4 * time.Second, 8 * time.Second}
	// Every way of the session silent trialAfter: a way of another kind
	// is made beside them, within trialBuild, and of trialKinds kinds at
	// the most, where one is made and stopped in its turn. After a trial
	// none for trialAgain, a second longer each time in a row, to five.
	trialAfter = 4 * time.Second
	trialBuild = 5 * time.Second
	trialKinds = 3
	// Once the new way answers, the silent ones have as long again as they
	// were silent to answer too, trialGrace at least and trialGraceMost at
	// most: a line that stalled lets a new connection, and queries, through
	// at once, while what was sent on an old one waits for the system to
	// send it again, some seconds later. The session's bytes go over the
	// new way meanwhile.
	trialGrace     = time.Second
	trialGraceMost = 6 * time.Second
	trialAgain     = time.Second
	// carriesWithin is how soon a way made beside short connections has to have shown
	// that it carries on (goshort.go).
	carriesWithin = 15 * time.Second
	// A session that goes over short connections (goshort.go), or over DNS (best.go; and
	// connecting, where one over DNS was first), is slow, and whichever way carries on is to
	// have it soon: the next that is tried is begun quickAfter after the one before, and not
	// the head start of connecting. Beside short connections quickMost of them are under way
	// at once at the most: as many as there are where nobody answers any, for the ten
	// seconds each is waited for then (nothing.go). With fewer the first of those would keep
	// the one that is answered from its turn. Taking a session off DNS, quickDNS.
	quickAfter = time.Second
	quickMost  = 10
	quickDNS   = 3
)

// errAnotherTook is why a way being made for a session is called off: another has it.
var errAnotherTook = errors.New("engine: another way took the session")

// movesMost is how many ways to move the session to are made side by side.
const movesMost = 3

// errNotShared is why a chain cannot carry the session of another.
var errNotShared = errors.New("engine: this chain's session cannot be carried by several ways")

// extra is a chain kept beside the chosen one, carrying its session.
type extra struct {
	ch    *chain.Chain
	index int
	down  time.Time // when its way went down; zero while up
	made  time.Time // when it was up
	// filled is with how much it was asked to be filled, and whole, that all of it came.
	filled uint64
	whole  bool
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
		// laned is the chosen chain last given its further connections,
		// lanesGiven whether one was; trialNot, when the next trial may
		// be made.
		laned      *chain.Chain
		lanesGiven bool
		trialNot   time.Time
		stalled    int // trials in a row in which nothing answered
		// shortOf is the chosen chain last seen to go over short connections
		// (goshort.go), and wholeAt, when a whole one is tried beside them.
		shortOf *chain.Chain
		wholeAt time.Time
		// carrying tells of a chain that was found to carry on, of a kind whose
		// connections were stopped before.
		carrying = make(chan int)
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
	// A way to be kept ready is made beside the loop, one at a time: where
	// it gets no answer that takes a while, and the session may have to move
	// meanwhile. One that carries on, for a session that goes over short
	// connections, is looked for as in connecting: the next is begun beside those
	// before a moment later (quickAfter), or once one failed. making are those being
	// made, and begun is when the last was; callOffs call those for such a session off, once
	// one has it.
	type readied struct {
		x   *extra
		i   int
		c   string
		err error
		// well: it is of use over short connections (goesWell), as far as is known by now.
		well bool
	}
	ready, making := make(chan readied, 1), map[int]bool{}
	callOffs := map[int]context.CancelCauseFunc{}
	callOff := func() {
		for i, stop := range callOffs {
			stop(errAnotherTook)
			delete(callOffs, i)
		}
	}
	var begun time.Time
	// beside makes a way over DNS beside the others while those are in trouble; tried are the
	// chains the session could not be moved to since that began.
	beside, tried := &besideDNS{e: e, s: s}, map[int]bool{}
	defer beside.close()
	// Ways to move the session to are made beside the loop too, as in connecting: the next is
	// begun beside those before once they had their head start, or one failed; and the first
	// that is up has the session. moving are those being made, moveBegun is when the last was,
	// and moved are those that came of it.
	moves, moving := make(chan readied, movesMost), map[int]bool{}
	var moveBegun time.Time
	var moved []*extra
	defer func() {
		for range moving {
			if r := <-moves; r.x != nil {
				r.x.ch.Close()
			}
		}
		for _, x := range moved {
			x.ch.Close()
		}
	}()
	defer func() {
		for range making {
			if r := <-ready; r.x != nil {
				r.x.ch.Close()
			}
		}
		for _, x := range extras {
			x.ch.Close()
		}
		e.showExtras(nil)
	}()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		case <-s.waysPoke:
		case i := <-carrying:
			delete(resting, i)
			delete(failed, i)
		case r := <-ready:
			delete(making, r.i)
			if stop := callOffs[r.i]; stop != nil {
				stop(nil)
				delete(callOffs, r.i)
			}
			if errors.Is(r.err, errAnotherTook) {
				e.log.Debug("a way being made for the session is not needed: another took it", "chain", r.c)
				break
			}
			if r.err != nil {
				e.log.Info("another way could not carry the session; tried again later", "chain", r.c, "err", r.err)
				rest(r.i, time.Now())
				begun = time.Time{}
				break
			}
			delete(failed, r.i)
			e.log.Info("another way carries the session too", "chain", r.x.ch.String())
			extras = append(extras, r.x)
		case r := <-moves:
			delete(moving, r.i)
			if r.err == nil {
				moved = append(moved, r.x)
				break
			}
			e.log.Info("a way to move to could not be made; the next is tried", "chain", r.c, "err", r.err)
			if !errors.Is(r.err, errChoked) || !r.well {
				tried[r.i] = true
				rest(r.i, time.Now()) // or it is made again over short connections, in its turn
			}
			moveBegun = time.Time{}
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
		// Each connection of the chosen chain's is stopped after few packets: the
		// session goes over many of them, unless another way carries on.
		few, short := e.goShort(network, at.profile.Chains, at.index, chosen, extras)
		if short || e.renewedInTime(network, chosenChain) {
			e.steady.mended(network, chosenChain)
		}
		switch {
		case !short:
			shortOf = nil
		case shortOf != chosen:
			shortOf, wholeAt = chosen, now.Add(knob(&wholeEvery))
		case !now.Before(wholeAt):
			wholeAt = now.Add(knob(&wholeEvery))
			s.work.Go(func() {
				if i := e.tryWholes(s, network, at.profile.Chains, at.index); i >= 0 {
					select {
					case carrying <- i:
					case <-s.ctx.Done():
					}
				}
			})
		}
		if peer == "" || !shares(chosen) {
			want = 0
		} else if short {
			want = len(at.profile.Chains) // one that carries on is looked for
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
		} else {
			stalled = 0
		}
		if standing(chosen) {
			chosenDown = time.Time{}
		} else if chosenDown.IsZero() {
			chosenDown = now
		}
		// The way in use is to be left (below), or in trouble otherwise: one over DNS is made
		// beside it. (Each of its connections stopped, and short ones of no use: there is
		// nothing to wait for.)
		rests, useless := e.steady.leave(network, chosenChain, now), e.limitsOf(network, chosenChain).Useless()
		leave, dead := rests || useless, s.left.isLeft(chosen)
		trouble := leave || dead || silence >= dnsSilent || !chosenDown.IsZero()
		if beside.tell(at, trouble && peer != "" && shares(chosen) && !chosenChain.OverDNS(), now); !trouble {
			clear(tried)
		}
		if silence > 0 && silence < dnsSilent {
			time.AfterFunc(dnsSilent-silence, s.pokeWays)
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
			case short && !hasCarried(at.profile.Chains, x, few) && (x.filled < wholeSize(few) || now.Sub(x.made) >= knob(&carriesWithin)):
				// One is made anew, and filled with more, or another tried.
				letGo(x, "it is not known to carry on where connections are stopped after few packets")
				if x.filled >= wholeSize(few) {
					rest(x.index, now)
				}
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

		// One that carries on takes the session from short connections.
		if x := e.carriesOn(network, at.profile.Chains, extras, few, now); short && x != nil && now.Sub(lastPromote) >= promoteAfter {
			e.carriedOn(network, at.profile.Chains[x.index], x)
			if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: x.index, chain: x.ch, why: "it carries on, and the connections of the way before are stopped after few packets"}); err == nil {
				extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x })
				chosenDown, lastPromote = time.Time{}, now
				callOff()
				if r, ok := e.steady.stoppedShort(network, chosenChain, now); ok {
					e.saidRested(r)
				}
				e.setSteadiness(SteadyMoved)
				e.remember(at, x.index)
			}
			continue
		}

		// The chosen kind of way does not hold on this network: the
		// session moves to another kind, nothing open through the tunnel
		// lost; until then the chosen chain makes its way again each time
		// it is stopped. Not to one over DNS from a kind that carries a
		// good deal before each time it is stopped (steady.carries): that
		// brings more, unless it stays down. Or what is asked through it gets no answer
		// (dead.go). Or it has been down for a while, and the way over DNS made
		// beside it is the only one that answers: any other does better. That one
		// has the session once each of the others was tried, and came to nothing.
		over := beside.up()
		if over != nil && over.index >= len(at.profile.Chains) {
			over = nil
		}
		// Down having brought little, while another answers: its kind carries little here
		// (small.go).
		downWithLittle := func() {
			if own, ok := ownOf(chosen); ok && !chosenChain.OverDNS() && !s.carriedBig.Load() && !sleptThrough(own) {
				if need, _ := e.mustCarry(network, at.profile.Chains, chosenChain, now); own.Received < need {
					e.noteCarried(network, at.profile.Chains, chosenChain, false, now)
				}
			}
		}
		stuck := over != nil && !chosenDown.IsZero() && now.Sub(chosenDown) >= promoteAfter &&
			!slices.ContainsFunc(extras, func(x *extra) bool { return standing(x.ch) })
		var order []int
		skip := func(i int) bool {
			t, ok := resting[i]
			return ok && now.Before(t)
		}
		if leave || dead || stuck {
			if dead {
				order = e.deadOrder(s, network, at.profile.Chains, at.index, extras, skip, now)
			} else {
				order = e.moveOrder(network, at.profile.Chains, at.index, skip, now)
				if !rests && !stuck {
					// It would do no better on one that is of as little use, nor stay there.
					order = slices.DeleteFunc(order, func(i int) bool { return e.limitsOf(network, at.profile.Chains[i]).Useless() })
				}
			}
			order = slices.DeleteFunc(order, skip)
			left := slices.DeleteFunc(slices.Clone(order), func(i int) bool { return tried[i] || moving[i] })
			switch {
			case len(left) > 0:
				order = left
			case len(moving)+len(moved) > 0:
				order = nil
			default:
				clear(tried)
				if over != nil && (dead || !e.steady.carries(network, chosenChain) || stuck && now.Sub(chosenDown) >= moveBuild) {
					order = []int{over.index}
				}
			}
		} else if len(moved) > 0 {
			// None is needed for that any more: they are as any other kept ready.
			extras, moved = append(extras, moved...), nil
		}
		switch {
		case len(moving)+len(moved) > 0:
		case dead:
			if len(order) == 0 {
				if !beside.making() {
					s.left.cannot(chosen)
				}
				continue
			}
		case leave && len(order) == 0:
			// Nothing else to go to: said so.
			e.setSteadiness(SteadyNot)
		case !leave && e.steady.rests(network, at.profile.Chains, now):
			e.setSteadiness(SteadyMoved)
		case !leave:
			e.setSteadiness("")
		}
		if (leave || dead || stuck) && len(order)+len(moving)+len(moved) > 0 {
			var x *extra
			for len(moved) > 0 && x == nil {
				if x, moved = moved[0], moved[1:]; x.index >= len(at.profile.Chains) || !standing(x.ch) {
					x.ch.Close()
					x = nil
				}
			}
			if x == nil && len(order) > 0 {
				i := order[0]
				for _, k := range extras {
					if k.index == i && standing(k.ch) {
						x = k
					}
				}
				switch {
				case x != nil:
				case at.profile.Chains[i].OverDNS():
					if x = beside.take(); x == nil {
						continue
					}
					s.triedAll.Store(true)
				case len(moving) == 0 || len(moving) < movesMost && now.Sub(moveBegun) >= e.raceAfter:
					within := moveBuild
					if dead {
						within = min(within, knob(&deadMove))
					}
					moving[i], moveBegun = true, now
					time.AfterFunc(e.raceAfter, s.pokeWays) // the next's turn
					go func() {
						x, err := e.addWayTaken(s, at, i, ways.Kind() == config.WaysSplit, within, knob(&provesMove))
						moves <- readied{x: x, i: i, c: at.profile.Chains[i].Stages(), err: err, well: e.goesWell(network, at.profile.Chains[i])}
					}()
				}
			}
			if x == nil {
				continue
			}
			i := x.index
			why := "the ways it was on do not hold on this network"
			switch {
			case dead:
				why = "what was asked through the way before got no answer"
			case stuck:
				why = "the way before is down, and one over DNS alone carried the session"
			}
			before, had := ownOf(chosen)
			if stuck && !dead {
				downWithLittle()
			}
			extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x }) // closed, where it is not taken
			if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: i, chain: x.ch, why: why}); err == nil {
				chosenDown, lastPromote = time.Time{}, now
				clear(tried)
				e.forcedAt.Store(now.UnixNano())
				delete(failed, i)
				e.remember(at, i)
				if stuck && !dead {
					e.steady.lost(network, now)
				}
				if dead {
					// The way before is to blame only where this one
					// brings the answers it did not.
					if e.askAll(s.ctx, x.ch, at.settings.Health.Targets, knob(&deadProbe)) == nil && had && !sleptThrough(before) {
						resting[at.index] = now.Add(knob(&deadRest))
						e.wayStopped(s, network, chosenChain, before)
						e.blame(s, at.index, e.steady.didWellUntil(network, chosenChain, time.Now()), now)
					}
				} else {
					e.setSteadiness(SteadyMoved)
				}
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
		// other takes its place, and is looked at the next time round.
		promoted := false
		if !chosenDown.IsZero() && now.Sub(chosenDown) >= promoteAfter && now.Sub(lastPromote) >= promoteAfter {
			for _, x := range extras {
				if !standing(x.ch) {
					continue
				}
				downWithLittle()
				if err := e.swap(swapCommand{gen: at.gen, index: at.index, to: x.index, chain: x.ch, why: "its way is down; another way carries the session"}); err == nil {
					extras = slices.DeleteFunc(extras, func(o *extra) bool { return o == x })
					resting[at.index] = now
					chosenDown, lastPromote, promoted = time.Time{}, now, true
					e.forcedAt.Store(now.UnixNano())
					e.steady.lost(network, now)
				}
				break
			}
		}
		if promoted {
			continue
		}

		// Every way silent a while: a way of another kind tells a way
		// that is stopped from a line that stalls.
		if silence >= trialAfter && !movingOf(chosen) && !now.Before(trialNot) && peer != "" && shares(chosen) {
			if !s.trial.Try() {
				continue // the same way is being made again: that first
			}
			var moved bool
			extras, moved = e.trial(s, at, chosen, extras, network, want, silence)
			s.trial.Leave()
			if moved {
				// The way moved to goes silent in its turn, if it does,
				// before the next.
				chosenDown, lastPromote, trialNot, stalled = time.Time{}, time.Now(), time.Time{}, 0
			} else {
				stalled++
				trialNot = time.Now().Add(trialAgain * time.Duration(min(stalled, 5)))
			}
			continue
		}

		// A way kept ready, once the chosen chain has carried the session
		// a few seconds. One at once where the check of the connection got
		// no answer while its ways answer and none is kept.
		// Off a way over DNS, the others are tried one at a time by the
		// look for a faster way (best.go).
		quick := min(e.raceAfter, knob(&quickAfter))
		if len(making) == 0 || short && len(making) < knob(&quickMost) && now.Sub(begun) >= quick {
			need := len(making) == 0 && s.needWay.Swap(false) && !slices.ContainsFunc(extras, func(x *extra) bool { return standing(x.ch) })
			if (len(extras) < want && silence == 0 && !chosenChain.OverDNS() && (short || now.Sub(at.since) >= wait)) || need {
				if i := e.nextWay(at, ways.Kind(), extras, making, resting, now); i >= 0 {
					making[i], begun = true, now
					ctx, how := s.ctx, addWay{split: ways.Kind() == config.WaysSplit, within: buildTimeout, most: knob(&provesMost), counted: true}
					if short {
						time.AfterFunc(quick, s.pokeWays) // the next's turn
						ctx, callOffs[i] = context.WithCancelCause(ctx)
						how.answered = true
					}
					go func() {
						x, err := e.addWayAs(ctx, s, at, i, how)
						ready <- readied{x: x, i: i, c: at.profile.Chains[i].Stages(), err: err}
					}()
				}
			}
		}

		names := make([]string, 0, len(extras)+1)
		for _, x := range extras {
			names = append(names, x.ch.String())
		}
		if name := beside.name(); name != "" {
			names = append(names, name)
		}
		if !slices.Equal(names, shown) {
			shown = names
			e.showExtras(names)
		}
	}
}

// trial makes, every way of the session having been silent for silence,
// a way beside them of another kind (trialOrder, makeTrial), to tell a way that is
// stopped from a line that stalls: not one over DNS, which is made beside them by
// then and not waited for (beside.go). If one answers while they stay silent, they were stopped:
// each is counted so, as one lost young where it was, and the session moves
// to the new way at once. If none is made, or the silent ways answer
// meanwhile, the line stalled, and nothing is counted.
// It returns the ways kept beside the chosen one from then, and whether
// the session moved. The caller holds the session's gate (session.trial).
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
	began := time.Now()
	x, err := e.makeTrial(s, at, order, answered)
	if err != nil {
		e.log.Info("no way made beside them answered either: the line stalls; nothing is counted, and the ways are waited for", "err", err)
		stalls()
		return extras, false
	}
	i := x.index
	end := time.Now().Add(min(max(time.Since(began)+silence, trialGrace), trialGraceMost))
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
		if len(extras) < want && standing(x.ch) {
			return append(extras, x), false
		}
		x.ch.Close()
		return extras, false
	}
	// Stopped: counted so, and the session moves to the way that answers.
	now := time.Now()
	for _, w := range silent {
		c := chains[w.index]
		e.wayStopped(s, network, c, w.own)
		named := e.nameLeft(network, c, w.own.Shown)
		// One that carried little since it was taken, stopped while
		// another answered, carries little here (small.go).
		if w.x == nil && !c.OverDNS() && !named && !s.carriedBig.Load() && !sleptThrough(w.own) {
			e.noteCarried(network, chains, c, false, now)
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

// makeTrial makes the ways a trial takes, in order, one at a time: trialKinds at
// the most, each within trialBuild, until one
// answers and carries more than its first bytes; the next only where the one
// before was stopped, or refused, as one that gets no answer at all says
// that the line may be stalling. It ends without one when none answers, or once
// over says that the silent ways answer again.
func (e *Engine) makeTrial(s *session, at lookReply, order []int, over func() bool) (*extra, error) {
	split := at.settings.Ways.Kind() == config.WaysSplit
	chains := at.profile.Chains
	try := func(i int, d time.Duration) (*extra, error) {
		ctx, cancel := context.WithCancel(s.ctx)
		defer cancel()
		go func() {
			look := time.NewTicker(100 * time.Millisecond)
			defer look.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-look.C:
					if over() {
						cancel()
						return
					}
				}
			}
		}()
		return e.addWayAs(ctx, s, at, i, addWay{split: split, within: d, most: knob(&provesMove)})
	}
	var errs []error
	ended := func(err error) error {
		switch {
		case s.ctx.Err() != nil:
			return s.ctx.Err()
		case over():
			return errAnswerAgain
		}
		errs = append(errs, err)
		return nil
	}
	for n, i := range order {
		if n == trialKinds {
			break
		}
		x, err := try(i, trialBuild)
		if err == nil {
			return x, nil
		}
		if end := ended(err); end != nil {
			return nil, end
		}
		e.log.Info("a way made beside the silent ones does not answer either", "chain", chains[i].Stages(), "err", err)
		if timedOut(err) {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// timedOut reports whether err says that no answer came in time.
func timedOut(err error) bool {
	var t interface{ Timeout() bool }
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &t) && t.Timeout()
}

// errAnswerAgain is why a trial ends without a way: the silent ways answer.
var errAnswerAgain = errors.New("the silent ways answer again")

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

// envAlone is what chain c is built with on its own, beside the session: a
// session of its own, of one connection.
func (e *Engine) envAlone(c config.Chain) transport.Env {
	return e.learns(transport.Env{Logger: e.log, Beside: true, Prove: true, ProveSize: e.proofSize(e.networkNow(), c, time.Now()), RTC: e.rtc(), Names: e.names, CDN: e.cdnWays(c), System: e.systemResolvers}, c)
}

// envFor is what chain c of session s is built with: one connection to its
// server, the chosen chain being given more once it held (keepWays); and
// its ways told of.
func (e *Engine) envFor(s *session, settings config.Settings, c config.Chain, split bool) transport.Env {
	return e.learns(transport.Env{Logger: e.log, Keep: s.keep.Load(), Split: split, Renew: renewalOf(settings.Ways), Lanes: 1,
		Ways: e.wayNews(s, c), HeldAfter: heldAfter, Prove: true, ProveSize: e.proofSize(e.networkNow(), c, time.Now()), Trial: s.trial,
		RTC: e.rtc(), Names: e.names, CDN: e.cdnWays(c), WARP: e.warpWays, System: e.systemResolvers}, c)
}

// addWay builds chain i to carry the session too: its session stage finds
// the session the chosen chain shares and adds its own way to it.
func (e *Engine) addWay(s *session, at lookReply, i int, split bool) (*extra, error) {
	return e.addWayWithin(s, at, i, split, buildTimeout, knob(&provesMost))
}

// addWayTaken is addWayWithin for a way that is to have the session as soon as it is up: it
// goes over short connections at once where it is of use so (takenShort).
func (e *Engine) addWayTaken(s *session, at lookReply, i int, split bool, d, most time.Duration) (*extra, error) {
	return e.addWayAs(s.ctx, s, at, i, addWay{split: split, within: d, most: most, counted: true, taken: true})
}

// addWayWithin is addWay, the chain built within d, and seen to carry more
// than its first bytes within most (prove).
func (e *Engine) addWayWithin(s *session, at lookReply, i int, split bool, d, most time.Duration) (*extra, error) {
	return e.addWayAs(s.ctx, s, at, i, addWay{split: split, within: d, most: most, counted: true})
}

// addWay is how a chain is made to carry the session too.
type addWay struct {
	// split: the session's bytes go over all its ways.
	split bool
	// The chain is built within so long, and seen to carry more than its first bytes within
	// most (prove).
	within, most time.Duration
	// counted: one that fails counts against it (fresh.go), and its server is told (told.go).
	counted bool
	// taken: it is to have the session as soon as it is up (addWayTaken).
	taken bool
	// answered: it is waited for only while somebody answers (whileAnswered): there are
	// others to have its place.
	answered bool
	// steps, if not nil, are what it got through; and trouble, since when the session was in
	// trouble beside whose ways it is made, one over DNS (besideDNS).
	steps   *phase.Phases
	trouble time.Time
}

// addWayAs makes chain i carry the session too, as how says, until ctx, one of the session's,
// is done. One that was stopped for the name its decoy showed is made again behind the next
// (hellos.go).
func (e *Engine) addWayAs(ctx context.Context, s *session, at lookReply, i int, how addWay) (*extra, error) {
	for tries := 1; ; tries++ {
		x, again, err := e.addWayOnce(ctx, s, at, i, how)
		if !again || tries == helloTries {
			return x, err
		}
	}
}

// addWayOnce is one try of addWayAs; again: another name is to be tried.
func (e *Engine) addWayOnce(ctx context.Context, s *session, at lookReply, i int, how addWay) (x *extra, again bool, err error) {
	profiled := at.profile.Chains[i]
	network := e.Status().Network
	if e.steady.kindRests(network, profiled, time.Now()) {
		e.steady.triedResting(network, profiled, time.Now())
	}
	bctx, cancel := context.WithTimeout(ctx, how.within)
	defer cancel()
	start, steps := time.Now(), how.steps
	if steps == nil {
		steps = phase.New()
	}
	c := e.resolversFor(bctx, s, i, network)
	if how.answered {
		var over func()
		bctx, over = whileAnswered(bctx, profiled, steps)
		defer over()
	}
	env := e.envFor(s, at.settings, profiled, how.split)
	env.Beside = !how.taken || !e.takenShort(network, profiled)
	fresh := !env.Beside && e.freshShort(network, profiled)
	if few, on := e.overShort(network, at.profile.Chains[at.index]); on {
		// One that carries on is looked for, to take the session.
		env.ProveSize = max(env.ProveSize, wholeSize(few))
	}
	ch, err := chain.Build(phase.With(bctx, steps), e.cfg.Registry, env, c)
	e.own.say(profiled)
	if err != nil {
		for _, why := range []error{errAnotherTook, errNothing} {
			if errors.Is(context.Cause(bctx), why) {
				err = why
			}
		}
	}
	did := attempt{took: time.Since(start), err: err, phases: steps.Milliseconds()}
	if err != nil {
		if ctx.Err() == nil && how.counted {
			e.helloFailed(network, profiled, err, did.phases, silenceOf(e.out.active()) == 0)
			e.checked(s, network, at.profile.Chains, i, did)
		}
		return nil, false, err
	}
	steps.Mark(phase.Up)
	did.phases = steps.Milliseconds()
	e.noteDNS(s, i, c, ch, network)
	e.noteTakes(profiled, ch)
	if !shares(ch) || !standing(ch) {
		ch.Close()
		return nil, false, errNotShared
	}
	quiet(ch, true)
	did.proof, did.shown = prove(ctx, ch, how.most, nil), shownOf(ch)
	switch {
	case ctx.Err() != nil:
		ch.Close()
		return nil, false, context.Cause(ctx)
	case fresh && !e.shortsDo(network, profiled, ch, did.proof, false):
		ch.Close()
		return nil, false, errShortsToo
	case did.proof.health == choked:
		if how.counted && e.surelyChoked(ctx, s, ch, did.proof) {
			e.noteShort(network, profiled, did.proof.came, did.proof.lived, time.Now())
			if again = e.anotherName(network, profiled, ch); !again {
				did.err = errChoked
				e.checked(s, network, at.profile.Chains, i, did)
			}
		}
		ch.Close()
		return nil, again, errChoked
	}
	quiet(ch, false)
	e.noteTry(network, at.profile.Chains, i, did, time.Now())
	whole := did.proof.health == healthy
	did.proof.health = healthUnknown // what becomes of it is told later
	if !how.trouble.IsZero() {
		did.trouble = time.Since(how.trouble)
	}
	e.madeWay(s, network, profiled, did)
	inherit(ctx, ch)
	return &extra{ch: ch, index: i, made: time.Now(), filled: env.ProveSize, whole: whole}, false, nil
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

// sleptThrough reports whether the device slept since a word last came on own: it is silent, or
// gone, for that, and nothing is held against its kind of way.
func sleptThrough(own transport.OwnWay) bool {
	begun := own.Begun
	if begun.IsZero() {
		begun = own.Made
	}
	return awake.Through(begun, own.Heard, time.Now()) > 0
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
