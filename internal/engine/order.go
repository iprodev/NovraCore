// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// The orders the ways are taken in, by what is known of them on the
// network (steady.go, fresh.go): connecting, keeping a way ready beside the
// one in use, moving the session off a way that does not hold, leaving a
// way over DNS, and telling a way that is stopped from a line that stalls.

// What the tallies kept between runs must say of a kind of way for it to
// count as one that held on a network, or as one tried there (fresh.go).
const (
	heldTally  = 0.5
	triedTally = 0.05
)

// stand is how a chain stands on a network.
type stand struct {
	pair      string // its kind at its address; "" over DNS
	kind      string
	family    string // familyOf
	dns       bool
	kindRests bool // its kind rests at its address
	byDNS     bool // for having been stopped while DNS answered
	addrRests bool // its address rests as a whole
	held      bool // its kind held on the network, at any address
	passed    bool // the chain carried lately what it was filled with (prove.go)
	untested  bool // no way of its kind was tried at its address
	youngHere bool // a way of its kind at its address was lost young, and none held there since
	shaky     bool // the chain itself was lost young lately
	// little: its kind carries little on the network, and comes after
	// the ways over DNS (small.go); lately, within smallRetry.
	little, littleLately bool
}

// standOf is how chain i of chains stands on network at now.
func (e *Engine) standOf(network string, chains []config.Chain, i int, now time.Time) stand {
	c := chains[i]
	st := stand{kind: kindOf(c), family: familyOf(c), dns: c.OverDNS()}
	if st.dns {
		return st
	}
	if k := e.steady.key(c); k != "" {
		st.pair = k + " " + st.kind
	}
	st.kindRests = e.steady.kindRests(network, c, now)
	st.byDNS = e.steady.restsByDNS(network, c, now)
	st.addrRests = e.steady.addrRests(network, c, now)
	st.held = e.heldHere(network, chains, c, now)
	t := e.tally(network, c, now)
	st.passed = t.OK >= heldTally && t.OK > t.Failed+t.Young
	st.untested = e.untested(network, chains, c, now)
	st.youngHere = e.steady.youngHere(network, c)
	st.shaky = e.steady.shaky(network, c, now)
	st.little, st.littleLately = e.carriesLittle(network, chains, c, now)
	return st
}

// heldHere reports whether a way of c's kind held on network lately, at
// any address: as the engine saw it while it ran, or as the tallies kept
// between runs have it.
func (e *Engine) heldHere(network string, chains []config.Chain, c config.Chain, now time.Time) bool {
	if e.steady.kindHeld(network, c, now) {
		return true
	}
	kind := kindOf(c)
	for _, o := range chains {
		if !o.OverDNS() && kindOf(o) == kind && e.tally(network, o, now).Held >= heldTally {
			return true
		}
	}
	return false
}

// untested reports whether no way of c's kind was tried at c's address on
// network: not while the engine ran, nor as the tallies have it.
func (e *Engine) untested(network string, chains []config.Chain, c config.Chain, now time.Time) bool {
	if e.steady.tried(network, c) {
		return false
	}
	key, kind := e.steady.key(c), kindOf(c)
	for _, o := range chains {
		if !o.OverDNS() && kindOf(o) == kind && e.steady.key(o) == key && e.tally(network, o, now).weight() >= triedTally {
			return false
		}
	}
	return true
}

// split parts tries, chains of the profile in the order to try them, into
// those raced first and those raced only once those failed, on network.
// First: the ways whose kind does not rest at their address, and whose
// address does not rest or whose kind held on the network; then the ways
// over DNS. Later: the ways to an address that rests, those not tried there
// first; the kinds that carry little here (small.go); the chains lost
// young lately; and, once in their rest, the best form of each kind that
// rests. A way over DNS is so never tried before a way of a kind that held
// here, nor after one that carries little. Of the ways that brought little but are of use
// over short connections (goshort.go) one of each kind is before those over DNS, however
// many forms it may begin in: where it does not come up, those are not kept waiting by all.
func (e *Engine) split(network string, chains []config.Chain, tries []int, now time.Time) (first, later []int) {
	var dns, behind, little, shaky, resting []int
	seen, short := map[string]bool{}, map[string]bool{}
	another := func(c config.Chain) bool {
		if brought, _ := e.broughtLittle(network, chains, c, now); !brought || !e.goesWell(network, c) {
			return false
		}
		kind, _ := limitKind(c)
		had := short[c.Peer()+" "+kind]
		short[c.Peer()+" "+kind] = true
		return had
	}
	for _, i := range tries {
		if i < 0 || i >= len(chains) {
			continue
		}
		st := e.standOf(network, chains, i, now)
		switch {
		case st.dns:
			dns = append(dns, i)
		case st.kindRests:
			if !seen[st.pair] && e.steady.mayTryResting(network, chains[i], now) {
				seen[st.pair] = true
				resting = append(resting, i)
			}
		case st.shaky:
			shaky = append(shaky, i)
		case st.little || another(chains[i]):
			little = append(little, i)
		case st.addrRests && !st.held:
			behind = append(behind, i)
		default:
			first = append(first, i)
		}
	}
	behind = e.untestedFirst(network, chains, behind, now)
	return append(first, dns...), slices.Concat(behind, little, shaky, resting)
}

// untestedFirst puts, of ways, those whose kind was not tried at their
// address first, the order otherwise kept.
func (e *Engine) untestedFirst(network string, chains []config.Chain, ways []int, now time.Time) []int {
	var fresh, other []int
	for _, i := range ways {
		if e.untested(network, chains, chains[i], now) {
			fresh = append(fresh, i)
		} else {
			other = append(other, i)
		}
	}
	return append(fresh, other...)
}

// nextWay is the chain to add beside the chosen one next, -1 for none, of
// the profile's ways to the same server not over DNS that are not being made
// already, whose kind does not rest and which were not lost young lately.
// Those of another family than the chosen one's come first (familyOf): two
// ways over QUIC side by side are stopped together, or lose their packets
// together, and a way kept ready is to answer when the chosen one does not.
// Of them, those to another address than the chosen one's before those to its
// own, through a CDN or to another address of the server's; and of each, the
// kinds that held on the network, then those that carried lately what they
// were filled with, then those not tried at their address yet, and at last those
// not tried at an address that rests. Then the same, of other kinds of the chosen one's
// family; its own kind at another address; the chosen kind in another form,
// and last the chosen chain itself again. A way of the chosen kind lost
// young at its address is not taken, nor one of a kind that carried little
// here lately, which comes after the ways over DNS (small.go), and one that
// did before is taken last. Split, the chosen chain comes first, unless it
// is over DNS. For a session that goes over short connections (goshort.go)
// those that failed here are taken again too, after the others: one may have
// come up since; and beside those being made one of another family first.
func (e *Engine) nextWay(at lookReply, mode string, extras []*extra, making map[int]bool, resting map[int]time.Time, now time.Time) int {
	chains := at.profile.Chains
	chosen := chains[at.index]
	network := e.netNow()
	_, short := e.overShort(network, chosen)
	usable := func(i int) bool {
		c := chains[i]
		if c.Off || c.OverDNS() || c.Peer() != chosen.Peer() || making[i] {
			return false
		}
		if t, ok := resting[i]; ok && now.Before(t) {
			return false
		}
		if e.steady.kindRests(network, c, now) || e.steady.shaky(network, c, now) {
			return false
		}
		if e.stoppedAfter(network, c).Few() > 0 {
			// One that carries on is wanted, and each of this one's connections is known to
			// be stopped: beside short ones, as the chosen one's are, unless it goes to
			// another address, where none is known to be; and where it brought little, for a
			// while (small.go).
			if _, lately := e.broughtLittle(network, chains, c, now); lately {
				return false
			}
			if short && (kindOf(c) == kindOf(chosen) && e.steady.key(c) == e.steady.key(chosen) || e.stoppedHere(network, chains, c, now)) {
				return false
			}
		}
		return i == at.index || !slices.ContainsFunc(extras, func(x *extra) bool { return x.index == i })
	}
	e.userOrdered(at.profile, network)
	chosenKind, chosenFamily := kindOf(chosen), familyOf(chosen)
	chosenKey := e.steady.key(chosen)
	// Each of these by whether it is of the chosen one's family, and to the
	// chosen one's address: 0 of another, elsewhere, 1 of the same, there.
	var held, passed, untried [2][2][]int
	var behind [2][]int
	var otherAddr, otherForm, little, failed []int
	for _, i := range e.orderFresh(chains, "", network, now) {
		if i == at.index || !usable(i) {
			continue
		}
		st, here, same := e.standOf(network, chains, i, now), 0, 0
		if e.steady.key(chains[i]) == chosenKey {
			here = 1
		}
		if st.family == chosenFamily {
			same = 1
		}
		switch {
		case st.littleLately:
		case st.little:
			little = append(little, i)
		case st.kind != chosenKind && st.held:
			held[same][here] = append(held[same][here], i)
		case st.kind != chosenKind && st.passed:
			passed[same][here] = append(passed[same][here], i)
		case st.kind != chosenKind && st.untested && !st.addrRests:
			untried[same][here] = append(untried[same][here], i)
		case st.kind != chosenKind && st.untested:
			behind[same] = append(behind[same], i)
		case st.kind == chosenKind && !st.youngHere && here == 0:
			otherAddr = append(otherAddr, i)
		case st.kind == chosenKind && !st.youngHere:
			otherForm = append(otherForm, i)
		case short:
			failed = append(failed, i)
		}
	}
	var order []int
	for same := range 2 {
		for here := range 2 {
			order = slices.Concat(order, held[same][here], passed[same][here], untried[same][here])
		}
		order = append(order, behind[same]...)
	}
	order = slices.Concat(order, otherAddr, otherForm, little)
	if mode == config.WaysSplit && !chosen.OverDNS() {
		order = append([]int{at.index}, order...)
	} else if !chosen.OverDNS() {
		order = append(order, at.index)
	}
	if len(making) > 0 {
		under := map[string]bool{}
		for i := range making {
			under[familyOf(chains[i])] = true
		}
		slices.SortStableFunc(order, func(a, b int) int {
			switch a, b := under[familyOf(chains[a])], under[familyOf(chains[b])]; {
			case a == b:
				return 0
			case b:
				return -1
			}
			return 1
		})
	}
	for _, i := range append(order, failed...) {
		if usable(i) {
			return i
		}
	}
	return -1
}

// moveOrder is the order the chains of the profile to move the session to,
// off chain from, are taken in, on network: of the same server, one of
// each kind at each address, none whose kind rests there and none lost
// young lately: the kinds that held on the network; those of use over short
// connections (goshort.go); those not tried at
// their address, at addresses that do not rest first; the others; those
// lost young at their address before; the ways over DNS; and the kinds
// that carry little here (small.go). Of those that did not hold, the ones like
// one that was stopped soon after it was taken come last (short.go).
//
// Of those of use over short connections there is one of each kind, on the wire
// (limitKind): where it comes to nothing the next form has its turn the next time, and the
// other kinds theirs before. That its ways were lost young before is no matter: it is seen
// to why. One that skip says, if not nil, is left out.
func (e *Engine) moveOrder(network string, chains []config.Chain, from int, skip func(i int) bool, now time.Time) []int {
	peer := chains[from].Peer()
	seen, well := map[string]bool{}, map[string]bool{}
	if k := e.steady.key(chains[from]); k != "" {
		seen[k+" "+kindOf(chains[from])] = true
	}
	var held, short, untried, behind, other, young, dns, little []int
	for _, i := range e.orderFresh(chains, "", network, now) {
		c := chains[i]
		if i == from || c.Off || c.Peer() != peer || skip != nil && skip(i) {
			continue
		}
		if c.OverDNS() {
			dns = append(dns, i)
			continue
		}
		st := e.standOf(network, chains, i, now)
		if e.goesWell(network, c) && !st.held {
			if kind, _ := limitKind(c); !well[kind] {
				well[kind] = true
				short = append(short, i)
			}
			continue
		}
		if st.kindRests || st.shaky || seen[st.pair] {
			continue
		}
		seen[st.pair] = true
		switch {
		case st.little:
			little = append(little, i)
		case st.held:
			held = append(held, i)
		case st.untested && !st.addrRests:
			untried = append(untried, i)
		case st.untested:
			behind = append(behind, i)
		case st.youngHere:
			young = append(young, i)
		default:
			other = append(other, i)
		}
	}
	rest := e.shortLast(network, chains, slices.Concat(untried, behind, other, young), now)
	return slices.Concat(held, short, rest, dns, little)
}

// exitOrder is the order the ways are tried in, one at a time, to take the
// session off the way over DNS in use (best.go), on network: of every
// server, one of each kind at each address, none over DNS and none lost
// young lately: the kinds that held on the network; those of use over short
// connections, one of each kind on the wire (moveOrder); those not tried at
// their address, whether it rests or not; the others; those lost young at
// their address before; the best form of each kind that rests, once in
// its rest, but for one that was stopped while DNS answered; and last the
// kinds that carried little here, but not lately (small.go). The server in
// use's first, in each.
func (e *Engine) exitOrder(network string, chains []config.Chain, from int, now time.Time) []int {
	peer := chains[from].Peer()
	seen, well := map[string]bool{}, map[string]bool{}
	var held, short, untried, other, young, resting, little []int
	order := e.orderFresh(chains, "", network, now)
	slices.SortStableFunc(order, func(a, b int) int {
		pa, pb := chains[a].Peer() == peer, chains[b].Peer() == peer
		switch {
		case pa == pb:
			return 0
		case pa:
			return -1
		}
		return 1
	})
	for _, i := range order {
		c := chains[i]
		if i == from || c.Off || c.OverDNS() || c.Peer() == "" {
			continue
		}
		st := e.standOf(network, chains, i, now)
		if e.goesWell(network, c) && !st.held {
			if kind, _ := limitKind(c); !well[c.Peer()+" "+kind] {
				well[c.Peer()+" "+kind] = true
				short = append(short, i)
			}
			continue
		}
		if st.shaky || seen[c.Peer()+" "+st.pair] {
			continue
		}
		seen[c.Peer()+" "+st.pair] = true
		switch {
		case st.littleLately, st.byDNS:
		case st.little:
			little = append(little, i)
		case st.kindRests:
			if e.steady.mayTryResting(network, c, now) {
				resting = append(resting, i)
			}
		case st.held:
			held = append(held, i)
		case st.untested:
			untried = append(untried, i)
		case st.youngHere:
			young = append(young, i)
		default:
			other = append(other, i)
		}
	}
	return slices.Concat(held, short, untried, other, young, resting, little)
}

// trialOrder is the order the ways are taken in to tell whether the
// session's silent ways are stopped or the line stalls (ways.go), on
// network: of the server in use, none over DNS and none whose kind rests:
// a kind none of the silent ways is that held on the network, then one that
// carried lately what it was filled with, then one not tried at its address,
// those of another family than the silent ones' first of all (familyOf);
// then the silent ways' kinds at other addresses, held, then not tried; and
// last the chosen chain itself, a new connection
// of it, unless its kind rests. None of a kind that carried little here
// lately (small.go). The ways over DNS come last, on any network: often
// the only way that answers where a censor stops a kind of way that was
// the session's only one; without them, every trial there would be taken
// for a stalled line. Where one carried on the network, they come before
// the chosen chain made again. silent are the pairs of the silent ways, the
// chosen one's among them.
func (e *Engine) trialOrder(network string, chains []config.Chain, chosen int, silent []string, now time.Time) []int {
	peer := chains[chosen].Peer()
	kinds := map[string]bool{}
	for _, p := range silent {
		kinds[p[len(keyOfPair(p))+1:]] = true
	}
	seen := map[string]bool{}
	dnsCarried := e.dnsCarried(network, chains, now)
	families := map[string]bool{}
	for _, c := range chains {
		if kinds[kindOf(c)] {
			families[familyOf(c)] = true
		}
	}
	var heldOther, passedOther, untriedOther, heldSame, untriedSame, dns []int
	for _, i := range e.orderFresh(chains, "", network, now) {
		c := chains[i]
		if i == chosen || c.Off || c.Peer() != peer {
			continue
		}
		if c.OverDNS() {
			if !chains[chosen].OverDNS() {
				dns = append(dns, i)
			}
			continue
		}
		st := e.standOf(network, chains, i, now)
		if st.kindRests || st.shaky || st.littleLately || st.pair == "" || seen[st.pair] || slices.Contains(silent, st.pair) {
			continue
		}
		seen[st.pair] = true
		switch {
		case !kinds[st.kind] && st.held:
			heldOther = append(heldOther, i)
		case !kinds[st.kind] && st.passed:
			passedOther = append(passedOther, i)
		case !kinds[st.kind] && st.untested:
			untriedOther = append(untriedOther, i)
		case kinds[st.kind] && st.held:
			heldSame = append(heldSame, i)
		case kinds[st.kind] && st.untested:
			untriedSame = append(untriedSame, i)
		}
	}
	other := slices.Concat(heldOther, passedOther, untriedOther)
	slices.SortStableFunc(other, func(a, b int) int {
		fa, fb := families[familyOf(chains[a])], families[familyOf(chains[b])]
		switch {
		case fa == fb:
			return 0
		case fb:
			return -1
		}
		return 1
	})
	order := slices.Concat(other, heldSame, untriedSame)
	// The chosen chain made again, after the others; not one over DNS,
	// whose own resolvers' pool tells a stalled line from resolvers that
	// stop (carrier), and a second link would only ask the same services.
	var again []int
	if !chains[chosen].OverDNS() && !e.steady.kindRests(network, chains[chosen], now) {
		again = []int{chosen}
	}
	if dnsCarried {
		return slices.Concat(order, dns, again)
	}
	return slices.Concat(order, again, dns)
}
