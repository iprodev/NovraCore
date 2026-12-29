// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"math/rand/v2"
	"slices"
	"time"
)

// While connected and calm, the engine tries another way or two now and
// then, each for a moment (built on its own, with a session of its own,
// and closed: some eighty kilobytes): what it knows of the ways here then is
// fresh when the one in use is lost, rather than what was so this morning.
// The ways it knows least of lately go first. Not while the device saves
// its battery or data (SetSaving), not where ways keep being lost, nor
// soon after the line stalled, not while a way over DNS is in use (the
// faster look does that), and never with ways.check "off".
var (
	checkFirst = 5 * time.Minute                                      // connected this long, the first check
	checkEvery = [2]time.Duration{20 * time.Minute, 30 * time.Minute} // between two, at random
	checkMost  = 2                                                    // ways tried each time
)

// SetSaving tells the engine whether the device saves its battery or its
// data: the other ways are not checked meanwhile.
func (e *Engine) SetSaving(on bool) { e.saving.Store(on) }

func checkWait(lo, hi time.Duration) time.Duration {
	if hi <= lo {
		return lo
	}
	return lo + time.Duration(rand.Int64N(int64(hi-lo)))
}

// keepChecking checks the other ways now and then, for as long as the
// session lasts.
func (e *Engine) keepChecking(s *session) {
	defer s.work.Done()
	wait := checkWait(checkFirst, checkFirst+checkFirst/2)
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(wait):
		}
		e.checkOthers(s)
		wait = checkWait(checkEvery[0], checkEvery[1])
	}
}

// checkOthers tries up to checkMost of the profile's other ways once, and
// notes how each did (fresh.go), and has the server told (told.go). It returns how many it tried.
func (e *Engine) checkOthers(s *session) int {
	look := make(chan lookReply, 1)
	if err := e.send(s.ctx, command{look: look}); err != nil {
		return 0
	}
	at := <-look
	if at.err != nil || at.gen != s.gen || !at.settings.Ways.Checks() {
		return 0
	}
	if e.saving.Load() {
		e.log.Debug("the other ways are not checked: the device saves its battery or data")
		return 0
	}
	if e.busy.Load() {
		return 0
	}
	network := e.netNow()
	now := time.Now()
	if e.steady.unsteady(network, now) || at.profile.Chains[at.index].OverDNS() || now.Sub(time.Unix(0, e.stalledAt.Load())) < knob(&bestStalled) {
		return 0
	}
	// One of each kind of way to each address, not the one in use, nor
	// those resting or shaky here, nor over DNS.
	seen := map[string]bool{e.steady.key(at.profile.Chains[at.index]) + " " + kindOf(at.profile.Chains[at.index]): true}
	var ways []int
	not := e.notUsed(network, at.profile.Chains)
	for i, c := range at.profile.Chains {
		if i == at.index || c.Off || c.Peer() == "" || c.OverDNS() || not[i] {
			continue
		}
		if e.steady.restsFor(network, c, now) || e.steady.shaky(network, c, now) {
			continue
		}
		k := e.steady.key(c) + " " + kindOf(c)
		if seen[k] {
			continue
		}
		seen[k] = true
		ways = append(ways, i)
	}
	// Those least known of lately first; and of several that nothing is known of, one that
	// begins with what was written for this network, whose writer waits to hear of it.
	own := func(i int) int {
		if at.profile.Chains[i].BeginsWithOwn() {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(ways, func(a, b int) int {
		return cmp.Or(cmp.Compare(e.tally(network, at.profile.Chains[a], now).weight(), e.tally(network, at.profile.Chains[b], now).weight()), cmp.Compare(own(a), own(b)))
	})
	ways = ways[:min(len(ways), checkMost)]
	for k, i := range ways {
		if k > 0 {
			select {
			case <-s.ctx.Done():
				return k
			case <-time.After(knob(&bestSpaced)):
			}
		}
		c := at.profile.Chains[i]
		did := e.measureWay(s.ctx, s, c)
		if s.ctx.Err() != nil {
			return k
		}
		e.checked(s, network, at.profile.Chains, i, did)
		if did.err != nil {
			e.log.Info("another way was checked: it does not carry", append([]any{"chain", c.Stages(), "after", did.took.Round(time.Millisecond).String(), "err", did.err}, did.proof.attrs()...)...)
			continue
		}
		e.log.Info("another way was checked: it connects", append([]any{"chain", c.Stages(), "took", did.took.Round(time.Millisecond).String(), "carries", did.proof.said()}, did.proof.attrs()...)...)
	}
	return len(ways)
}
