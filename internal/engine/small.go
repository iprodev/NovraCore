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
// connection there was given up, or lost, having carried less than that
// (and none since carried more) comes after the ways over DNS: in the
// connecting round, behind them, and the session is moved to it only
// after the ways over DNS; for smallRetry it is not made beside the
// connection, nor tried to leave DNS or to tell a stopped way from a
// stalled line, and after that it is tried for those last, so that a kind
// lost so for another reason is found to carry again: to leave DNS, on
// its own, the session left on DNS until smallCarried came through it
// (proveLittle). What the ways
// carried is kept between runs (Tally.Small, Tally.Big), for smallFor.
// Kinds that carried more, and kinds not tried, stay before DNS.
//
// And a connection not over DNS that has carried less than smallCarried
// since it connected is not kept on its pings when the check of it gets
// no answer (watch): it is given up at once.
const (
	smallCarried = 64 << 10
	smallFor     = 24 * time.Hour
)

// smallRetry is how long a kind that carried little is not tried at all;
// then, off DNS, it is tried on its own (proveLittle), within proveFor, and
// takes the session only once smallCarried came through it. The way over
// DNS answered meanwhile if it was not silent for littleSilent.
var (
	smallRetry   = time.Hour
	proveFor     = 30 * time.Second
	littleSilent = 8 * time.Second
)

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
// network: a way over DNS carried there, and of the chains of c's kind the
// last that was given up, or lost, carrying little was so later than any
// carried more, within smallFor; lately is that it was so within
// smallRetry.
func (e *Engine) carriesLittle(network string, chains []config.Chain, c config.Chain, now time.Time) (little, lately bool) {
	if c.OverDNS() || !e.dnsCarried(network, chains, now) {
		return false, false
	}
	kind := kindOf(c)
	var small, big time.Time
	for _, o := range chains {
		if o.OverDNS() || kindOf(o) != kind {
			continue
		}
		t := e.tally(network, o, now)
		if t.Small.After(small) {
			small = t.Small
		}
		if t.Big.After(big) {
			big = t.Big
		}
	}
	little = !small.IsZero() && small.After(big) && now.Sub(small) < smallFor
	return little, little && now.Sub(small) < smallRetry
}

// noteCarried notes what a connection of c carried on network: little,
// given up; or much.
func (e *Engine) noteCarried(network string, c config.Chain, big bool, now time.Time) {
	what := carriedSmall
	if big {
		what = carriedBig
	}
	e.note(network, c, what, now)
}

// noteLostCarried notes what a way of c that was lost carried, from the
// far end: a loss that tells of the way, of one not over DNS.
func (e *Engine) noteLostCarried(network string, c config.Chain, n transport.WayNews, now time.Time) {
	if !n.Lost || c.OverDNS() {
		return
	}
	switch {
	case n.Received >= smallCarried:
		e.noteCarried(network, c, true, now)
	case n.Counted:
		e.noteCarried(network, c, false, now)
	}
}
