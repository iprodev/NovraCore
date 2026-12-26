// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Twin queries. On a line that loses queries, each query goes twice: to
// the resolver chosen, and to one of another service, out of what is left
// over of that service's budget: one that asks in the same record type if
// there is one, else in another. While twins are on, the wire marks its
// queries so (Twins); the server gives both copies the same answer, or
// what of it fits a smaller type, keeping it for the copy that comes late
// (dnswire), and the wire takes the packets of whichever comes first.
//
// They are on while a connection begins, for its first queries, when they
// cost a few dozen queries and connecting gains most from them; after that
// they come on when, of the queries whose fate is known in the last few
// seconds, enough were lost, and go off when, over a longer while, few
// were: soon on, late off. Each query of a pair counts for itself, so that
// twins, which hide loss from the session, do not hide it from the count
// and turn themselves off. A count too small to say anything changes
// nothing.

const (
	// twinsFirst is how many queries a connection begins with twins on
	// for, before its loss is known.
	twinsFirst = 30
	// twinsSample is how many outcomes a window needs to say anything.
	twinsSample = 30
	// Twins come on over the loss of the last twinsOnWindow, and go off
	// over that of the last twinsOffWindow.
	twinsOnWindow  = 10 * time.Second
	twinsOffWindow = 30 * time.Second
)

// The loss twins come on at, and below which they go off.
var (
	twinsOnAt  = 0.05
	twinsOffAt = 0.025
)

// TwinsMode is when a link sends twin queries.
type TwinsMode int

const (
	TwinsAuto   TwinsMode = iota // as the loss says
	TwinsOff                     // never
	TwinsAlways                  // with every query, where there is a service for it
)

// ParseTwinsMode reads the "twins" option: "auto" (or empty), "off",
// "always".
func ParseTwinsMode(s string) (TwinsMode, error) {
	switch strings.ToLower(s) {
	case "", "auto":
		return TwinsAuto, nil
	case "off":
		return TwinsOff, nil
	case "always":
		return TwinsAlways, nil
	}
	return 0, fmt.Errorf("carrier: twins %q: auto, off or always", s)
}

// lossTally counts the queries whose fate came to be known, and those of
// them lost, by second, over the last twinsOffWindow.
type lossTally struct {
	mu      sync.Mutex
	at      time.Time // the second of buckets[0]
	buckets [int(twinsOffWindow / time.Second)]struct{ known, lost int }
	total   int
}

// add counts one query whose fate is known at now.
func (l *lossTally) add(now time.Time, lost bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollLocked(now)
	l.buckets[0].known++
	if lost {
		l.buckets[0].lost++
	}
	l.total++
}

// over returns the known and the lost of the last window.
func (l *lossTally) over(now time.Time, window time.Duration) (known, lost int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rollLocked(now)
	for i := 0; i < len(l.buckets) && time.Duration(i)*time.Second < window; i++ {
		known += l.buckets[i].known
		lost += l.buckets[i].lost
	}
	return known, lost
}

// count is how many outcomes were ever counted.
func (l *lossTally) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}

func (l *lossTally) rollLocked(now time.Time) {
	sec := now.Truncate(time.Second)
	if l.at.IsZero() {
		l.at = sec
		return
	}
	n := int(sec.Sub(l.at) / time.Second)
	if n <= 0 {
		return
	}
	if n >= len(l.buckets) {
		l.buckets = [len(l.buckets)]struct{ known, lost int }{}
	} else {
		copy(l.buckets[n:], l.buckets[:len(l.buckets)-n])
		for i := 0; i < n; i++ {
			l.buckets[i] = struct{ known, lost int }{}
		}
	}
	l.at = sec
}

// twinsDecide turns twins on or off, as the loss says.
func (p *pool) twinsDecide(now time.Time) {
	switch p.twinsMode {
	case TwinsOff:
		p.twinsOn.Store(false)
		return
	case TwinsAlways:
		p.twinsOn.Store(true)
		return
	}
	on := p.twinsOn.Load()
	if p.loss.count() < twinsFirst {
		p.twinsOn.Store(true)
		return
	}
	if !on {
		if known, lost := p.loss.over(now, twinsOnWindow); known >= twinsSample && float64(lost) >= twinsOnAt*float64(known) {
			p.twinsOn.Store(true)
			p.log.Info("DNS queries lost: twin queries on", "lost", lost, "of", known, "over", twinsOnWindow)
		}
		return
	}
	if known, lost := p.loss.over(now, twinsOffWindow); known >= twinsSample && float64(lost) < twinsOffAt*float64(known) {
		p.twinsOn.Store(false)
		p.log.Info("DNS queries seldom lost: twin queries off", "lost", lost, "of", known, "over", twinsOffWindow)
	}
}

// pickTwin chooses where the twin of a query sent to first, in record type
// t, goes: a usable resolver of another service, not on a leave, whose
// service has budget left over for it (service.spare); first of those
// asked in t too, whose answer can carry all its pair's does, the best
// scored first, and then any other. Nil when none has, or while a query
// waits for budget.
func (p *pool) pickTwin(first *resolver, t dnsmessage.Type, asked dnsmessage.Type, types []dnsmessage.Type, now time.Time) *resolver {
	if p.waiting.Load() > 0 {
		return nil // what is left over is for that query
	}
	type candidate struct {
		r     *resolver
		same  bool
		score float64
	}
	var cands []candidate
	domestic := p.needDomestic(now)
	for _, r := range p.inUse() {
		if r.svc == first.svc || !domestic && r.svc.isDomestic() {
			continue
		}
		r.svc.mu.Lock()
		banned := r.svc.bannedLocked(now)
		r.svc.mu.Unlock()
		if banned {
			continue
		}
		rt := asked
		if len(types) > 1 {
			rt = r.typeFor(types, asked)
		}
		r.mu.Lock()
		ok, score := r.usable(now), r.score()
		r.mu.Unlock()
		if ok {
			cands = append(cands, candidate{r, rt == t, score})
		}
	}
	slices.SortFunc(cands, func(a, b candidate) int {
		if a.same != b.same {
			if a.same {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.score, b.score)
	})
	seen := map[*service]bool{}
	for _, c := range cands {
		if seen[c.r.svc] {
			continue // its best resolver had no budget left over
		}
		seen[c.r.svc] = true
		if c.r.svc.spare(now, p.rate) {
			return c.r
		}
	}
	return nil
}

// Twins reports whether the link sends twin queries now
// (transport.Twinner): the wire marks its queries while it does. So it does while the
// tunnel's server is asked itself beside the resolvers, or is, and may fall silent.
func (p *pool) Twins() bool { return p.twinsOn.Load() || p.its != nil && p.its.twins() }
