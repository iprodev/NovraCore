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
// that other takes its place. A way to another address than the chosen
// one's is kept first: where a network stops the ways to an address, it
// stops them all. A way over DNS is kept last: it is added after every
// other, and when the chosen chain is over DNS, any other kept beside it
// whose way is up takes its place at once. Ways that did not hold on the
// network lately are not kept, and where the chosen one's do not, the
// session moves (steady.go).

// How the ways are kept, and how soon things are done about them.
var (
	waysEvery    = time.Second      // how often the ways are looked at
	promoteAfter = 3 * time.Second  // the chosen way down this long: another takes its place
	extraDown    = 10 * time.Second // another way down this long is let go
	extraRest    = 30 * time.Second // a way that could not be added is not tried again for this long, twice as long each time after
	extraRestMax = 10 * time.Minute
	moveBuild    = 15 * time.Second // the longest a way to move to may take to be built
	// guardedExtras is how many ways are kept ready beside the one in
	// use while the network is unsteady.
	guardedExtras = 2
)

// errNotShared is why a chain cannot carry the session of another.
var errNotShared = errors.New("engine: this chain's session cannot be carried by several ways")

// extra is a chain kept beside the chosen one, carrying its session.
type extra struct {
	ch    *chain.Chain
	index int
	down  time.Time // when its way went down; zero while up
}

// keepWays keeps the other ways of the session for as long as the engine
// is connected, and lets them go when it is not.
// extraAfter is how long after the chain in use took over the ways kept
// beside it are added: between the two, at random. A browser does not
// open a second site's connections in the moment it opens the first.
var extraAfter = [2]time.Duration{8 * time.Second, 16 * time.Second}

func extraWait() time.Duration {
	lo, hi := extraAfter[0], extraAfter[1]
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)))
}

func (e *Engine) keepWays(s *session) {
	defer s.work.Done()
	wait := extraWait()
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
	)
	rest := func(i int, now time.Time) {
		resting[i] = now.Add(min(extraRest<<min(failed[i], 5), extraRestMax))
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
		peer := at.profile.Chains[at.index].Peer()
		now := time.Now()
		// Where ways keep being lost, two are kept ready beside the one in
		// use (one of them taking over at once when it is lost), until the
		// network is calm again; unless only one way is asked for.
		guarded := e.steady.unsteady(network, now) && ways.Kind() != config.WaysOne
		if guarded {
			want = max(want, guardedExtras)
		}
		if peer == "" || !shares(chosen) {
			want = 0
		}
		if guarded != wasGuarded {
			wasGuarded = guarded
			e.setGuarded(guarded)
			if guarded {
				e.log.Info("ways keep being lost on this network: more ways are kept ready beside the one in use", "ready", want)
			} else {
				e.log.Info("the network has been calm a while: as many ways as asked for are kept")
			}
		}

		// The ways kept: those down too long, of another server, or more
		// than wanted, go.
		for _, x := range slices.Clone(extras) {
			switch {
			case x.index >= len(at.profile.Chains) || at.profile.Chains[x.index].Peer() != peer:
				letGo(x, "it reaches another server")
			case e.steady.shaky(network, at.profile.Chains[x.index], now):
				letGo(x, "its ways do not hold on this network")
				resting[x.index] = now.Add(steadyWindow)
			case standing(x.ch):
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

		// The chosen chain's ways do not hold on this network: the
		// session moves to one of another address, or of another kind,
		// or over DNS, at once, nothing open through the tunnel lost.
		leave := e.steady.leave(network, at.profile.Chains[at.index], now)
		var order []int
		if leave {
			order = slices.DeleteFunc(e.steady.moveOrder(network, at.profile.Chains, at.index, now), func(i int) bool {
				t, ok := resting[i]
				return ok && now.Before(t)
			})
		}
		switch {
		case leave && len(order) == 0:
			// Nothing else to go to: said so, and the ways are made
			// again less and less often.
			e.setSteadiness(SteadyNot)
		case !leave && e.steady.rests(network, at.profile.Chains, now):
			e.setSteadiness(SteadyMoved)
		case !leave:
			e.setSteadiness("")
		}
		if leave && len(order) > 0 {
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
				if e.cfg.Memory != nil {
					if err := e.cfg.Memory.Remember(at.profile.ID, network, at.profile.Chains[i].Digest()); err != nil {
						e.log.Debug("the way moved to could not be noted", "err", err)
					}
				}
				e.setSteadiness(SteadyMoved)
			}
			continue
		}

		// A way not over DNS, its way up, takes the place of a chosen
		// way over DNS at once; what was kept is looked at again the
		// next time round.
		if at.profile.Chains[at.index].OverDNS() && now.Sub(lastPromote) >= promoteAfter {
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

		// More ways, if more are asked for, once the chain in use has
		// carried the session a while.
		for len(extras) < want && (now.Sub(at.since) >= wait || guarded) {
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

// nextWay is the chain to add next, -1 for none: in standby the profile's
// other ways to the same server first, then the chosen way's own again;
// split, the chosen way's own first, unless it is over DNS. Of the other
// ways, those over DNS come last. Ways resting, off, or of another server
// are left out; only the chosen way is taken twice.
func (e *Engine) nextWay(at lookReply, mode string, extras []*extra, resting map[int]time.Time, now time.Time) int {
	peer := at.profile.Chains[at.index].Peer()
	network := e.netNow()
	usable := func(i int) bool {
		c := at.profile.Chains[i]
		if c.Off || c.Peer() != peer {
			return false
		}
		if t, ok := resting[i]; ok && now.Before(t) {
			return false
		}
		// Ways that did not hold on this network lately are not kept.
		if e.steady.shaky(network, c, now) || e.steady.resting(network, c, now) {
			return false
		}
		return i == at.index || !slices.ContainsFunc(extras, func(x *extra) bool { return x.index == i })
	}
	// Another kind of way first (QUIC beside TLS, not TLS in another
	// form), then the same kind in another form, then the chosen chain
	// again.
	kind := func(i int) string {
		if c := at.profile.Chains[i]; c.Session != nil {
			return c.Session.Type
		}
		return at.profile.Chains[i].Stages()
	}
	used := map[string]bool{kind(at.index): true}
	for _, x := range extras {
		used[kind(x.index)] = true
	}
	// In the order what the ways did here lately gives (fresh.go).
	e.userOrdered(at.profile, network)
	byFresh := e.orderFresh(at.profile.Chains, "", network, now)
	var others []int
	for _, i := range byFresh {
		if i != at.index && !used[kind(i)] {
			others = append(others, i)
		}
	}
	for _, i := range byFresh {
		if i != at.index && used[kind(i)] {
			others = append(others, i)
		}
	}
	// A way to an address none of the ways in use reach first: where the
	// network stops the ways to one address, it stops them all, whatever
	// they speak.
	taken := map[string]bool{}
	if here := e.steady.key(at.profile.Chains[at.index]); here != "" {
		taken[here] = true
	}
	for _, x := range extras {
		if x.index < len(at.profile.Chains) {
			if k := e.steady.key(at.profile.Chains[x.index]); k != "" {
				taken[k] = true
			}
		}
	}
	slices.SortStableFunc(others, func(a, b int) int {
		ea := taken[e.steady.key(at.profile.Chains[a])]
		eb := taken[e.steady.key(at.profile.Chains[b])]
		switch {
		case ea == eb:
			return 0
		case eb:
			return -1
		}
		return 1
	})
	others = config.DNSLast(at.profile.Chains, others)
	var order []int
	if ownFirst := mode == config.WaysSplit && !at.profile.Chains[at.index].OverDNS(); ownFirst {
		order = append(append(order, at.index), others...)
	} else {
		order = append(others, at.index)
	}
	for _, i := range order {
		if usable(i) {
			return i
		}
	}
	return -1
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

// addWay builds chain i to carry the session too: its session stage finds
// the session the chosen chain shares and adds its own way to it.
func (e *Engine) addWay(s *session, at lookReply, i int, split bool) (*extra, error) {
	return e.addWayWithin(s, at, i, split, buildTimeout)
}

// addWayWithin is addWay, the chain built within d.
func (e *Engine) addWayWithin(s *session, at lookReply, i int, split bool, d time.Duration) (*extra, error) {
	ctx, cancel := context.WithTimeout(s.ctx, d)
	defer cancel()
	network := e.Status().Network
	c := e.resolversFor(ctx, s, i, network)
	env := transport.Env{Logger: e.log, Keep: s.keep, Split: split, Renew: renewalOf(at.settings.Ways), Lanes: at.settings.Ways.LaneCount(), Ways: e.wayNews(s, at.profile.Chains[i]), Web: e.web(), RTC: e.rtc(), Names: e.names, CDN: e.cdnAddresses}
	ch, err := chain.Build(ctx, e.cfg.Registry, env, c)
	if err != nil {
		if s.ctx.Err() == nil {
			e.noteRace(network, at.profile.Chains, -1, []failureOf{{i, err}}, time.Now())
		}
		return nil, err
	}
	e.note(network, at.profile.Chains[i], connectedOnce, time.Now())
	e.noteDNS(s, i, c, ch, network)
	if !shares(ch) || !standing(ch) {
		ch.Close()
		return nil, errNotShared
	}
	inherit(ctx, ch)
	return &extra{ch: ch, index: i}, nil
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
