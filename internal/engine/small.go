// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Ways that carry little. Some censors let a kind of way up, and through
// it the first few kilobytes, and then let nothing more through, though
// the way's own small words (its pings) still answer. Up, such a way wins
// any race, and is kept on its pings; and a way over DNS that carried the
// session before is left for it again and again. So, on a network where a
// way over DNS carried smallCarried or more, a kind of way whose last
// connection there was given up, or lost, having carried less than that,
// another way answering (and none since carried more) comes after the
// ways over DNS: in the connecting round, behind them, and the session is
// moved to it only after the ways over DNS. For a while it is not made
// beside the connection, nor tried to leave DNS or to tell a stopped way
// from a stalled line; after that it is tried for those last: to leave
// DNS, on its own, the session left on DNS until the server's smallCarried
// came through it (proveLittle).
//
// Censors do not all stop a connection after as much: one that takes the
// session so, a proof having passed, is on trial until it has carried
// trialCarried over trialTime; one lost, or given up, before is back
// behind DNS, and is waited for twice as long before it is tried again:
// smallRetry, then twice, four, eight times as long, at most. What the
// ways carried, and how often a kind fell back so, is kept between runs
// (Tally.Small, Big, Proven, Tries), for smallFor, and then begins anew.
// Kinds that carried more, and kinds not tried, stay before DNS.
//
// And a connection not over DNS that has carried less than it must since
// it connected is not kept on its pings when the check of it gets no
// answer (watch): it is given up at once.
const (
	smallCarried = 64 << 10
	smallFor     = 24 * time.Hour
	trialCarried = 1 << 20
	trialTime    = 5 * time.Minute
	triesMost    = 3 // smallRetry << triesMost: eight hours
)

var (
	// littleCheck: a connection not over DNS that has brought less than
	// it must is checked after this long without a stream opening through
	// it, what trickles through it not counting.
	littleCheck = 20 * time.Second
	// smallRetry is how long a kind that carried little is not tried at
	// all, the first time; then, off DNS, it is tried on its own
	// (proveLittle), within proveFor. The way over DNS answered meanwhile
	// if it was not silent for littleSilent.
	smallRetry   = time.Hour
	proveFor     = 30 * time.Second
	littleSilent = 8 * time.Second
)

// kindNote is what the tallies say of a kind of way on a network: when a
// connection of it was last given up having carried little, carried
// enough, took the session after a proof; and how often it fell back
// after one.
type kindNote struct {
	small, big, proven time.Time
	tries              int
}

// kindNoteOf is what the tallies of chains of c's kind say on network.
func (e *Engine) kindNoteOf(network string, chains []config.Chain, c config.Chain, now time.Time) kindNote {
	var k kindNote
	kind := kindOf(c)
	for _, o := range chains {
		if o.OverDNS() || kindOf(o) != kind {
			continue
		}
		t := e.tally(network, o, now)
		if t.Small.After(k.small) {
			k.small, k.tries = t.Small, t.Tries
		}
		if t.Big.After(k.big) {
			k.big = t.Big
		}
		if t.Proven.After(k.proven) {
			k.proven = t.Proven
		}
	}
	return k
}

// onTrial reports whether the kind took the session after a proof and has
// carried neither enough nor little since.
func (k kindNote) onTrial() bool {
	return !k.proven.IsZero() && k.proven.After(k.big) && k.proven.After(k.small)
}

// fell reports whether the kind carried little again after a proof, and was neither proven
// nor carried enough since: what a connection of it brings that was made before the session
// left it says no more for it than before.
func (k kindNote) fell(now time.Time) bool {
	return k.tries > 0 && k.small.After(k.big) && k.small.After(k.proven) && now.Sub(k.small) < smallFor
}

// retryAfter is how long the kind is not tried after it last carried
// little.
func (k kindNote) retryAfter() time.Duration {
	return knob(&smallRetry) << min(k.tries, triesMost)
}

// dnsCarried reports whether a way over DNS of chains carried
// smallCarried or more on network within smallFor.
func (e *Engine) dnsCarried(network string, chains []config.Chain, now time.Time) bool {
	for _, c := range chains {
		if c.OverDNS() {
			if t := e.tally(network, c, now); !t.Big.IsZero() && now.Sub(t.Big) < smallFor {
				return true
			}
		}
	}
	return false
}

// carriesLittle reports whether c's kind comes after the ways over DNS on
// network, as it brought little there (broughtLittle), and is of no use over
// short connections either (goshort.go): of those each is to bring little.
func (e *Engine) carriesLittle(network string, chains []config.Chain, c config.Chain, now time.Time) (little, lately bool) {
	if e.goesWell(network, c) {
		return false, false
	}
	return e.broughtLittle(network, chains, c, now)
}

// broughtLittle reports whether c's kind brought little on network: a way
// over DNS carried there, and of the chains of c's kind the
// last that was given up, or lost, carrying little was so later than any
// carried enough or took the session after a proof, within smallFor;
// lately is that it was so within its retryAfter.
func (e *Engine) broughtLittle(network string, chains []config.Chain, c config.Chain, now time.Time) (little, lately bool) {
	if c.OverDNS() || !e.dnsCarried(network, chains, now) {
		return false, false
	}
	k := e.kindNoteOf(network, chains, c, now)
	little = !k.small.IsZero() && k.small.After(k.big) && k.small.After(k.proven) && now.Sub(k.small) < smallFor
	return little, little && now.Sub(k.small) < k.retryAfter()
}

// mustCarry is what a connection of c on network must bring for its kind
// to count as one that carries: smallCarried; and for one on trial,
// trialCarried, and until trialTime after it took the session, or, where
// it fell back, whenever that is.
func (e *Engine) mustCarry(network string, chains []config.Chain, c config.Chain, now time.Time) (bytes uint64, until time.Time) {
	if !c.OverDNS() {
		switch k := e.kindNoteOf(network, chains, c, now); {
		case k.onTrial():
			return trialCarried, k.proven.Add(trialTime)
		case k.fell(now):
			return trialCarried, time.Time{}
		}
	}
	return smallCarried, time.Time{}
}

// noteCarried notes what a connection of c, of chains, carried on
// network: little, given up; or enough. Little while its kind was on
// trial, the kind falls back behind DNS for twice as long as the time
// before; counted anew once the last time is smallFor old.
func (e *Engine) noteCarried(network string, chains []config.Chain, c config.Chain, big bool, now time.Time) {
	if big {
		e.note(network, c, carriedBig, now)
		return
	}
	tries := 0
	if !c.OverDNS() {
		k := e.kindNoteOf(network, chains, c, now)
		if !k.small.IsZero() && now.Sub(k.small) < smallFor {
			tries = k.tries
		}
		if k.onTrial() {
			tries++
			e.log.Info("a kind of way that took the session after a proof carried little again: it is tried again after longer",
				"kind", kindOf(c), "after", (knob(&smallRetry) << min(tries, triesMost)).String())
		}
	}
	e.noteSmall(network, c, tries, now)
}

// noteProven notes that c's kind took the session on network after a
// proof (proveLittle): it is on trial.
func (e *Engine) noteProven(network string, c config.Chain, now time.Time) {
	e.note(network, c, provenOnce, now)
}

// noteLostCarried notes what a way of c, of chains, that was lost carried,
// from the far end: a loss that tells of the way, of one not over DNS.
func (e *Engine) noteLostCarried(network string, chains []config.Chain, c config.Chain, n transport.WayNews, now time.Time) {
	if !n.Lost || c.OverDNS() {
		return
	}
	need, until := e.mustCarry(network, chains, c, now)
	switch {
	case n.Received >= need && !now.Before(until):
		e.noteCarried(network, chains, c, true, now)
	case n.Received < need && n.Counted:
		e.noteCarried(network, chains, c, false, now)
	}
}

// littleSince reports whether c's kind carries little on network, noted
// so at since or after: a connection of it taken at since has seen it so.
func (e *Engine) littleSince(network string, chains []config.Chain, c config.Chain, since time.Time) bool {
	now := time.Now()
	little, _ := e.carriesLittle(network, chains, c, now)
	return little && !e.kindNoteOf(network, chains, c, now).small.Before(since)
}
