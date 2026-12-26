// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"slices"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Some networks stop a connection only once it brought more than a way is filled
// with (prove.go), one of them every connection to a CDN over TCP after 75 to 105
// KB: it is taken for one that carries, and dies a moment later. Where one did,
// the ways made on the network after it are filled with more before they are
// taken, twice as much or four times, whichever is more than it brought; its kind
// rests at once, as it would bring as much again and stop; and those like it are
// tried after the others. That is kept for shortFor, between runs too, or until
// one like it brought more than any way is filled with.
const shortFor = 24 * time.Hour

// noteShort notes that a way of c, which had brought so much, was stopped by
// network lived after it was made, if that was soon after it was taken, and
// reports whether it was.
func (e *Engine) noteShort(network string, c config.Chain, brought uint64, lived time.Duration, now time.Time) bool {
	if c.OverDNS() || brought < transport.ProofSize || brought >= transport.ProofMost || lived >= transport.YoungFor {
		return false
	}
	before := e.proofSize(network, now)
	e.noteWith(network, c, stoppedShort, now, func(t *Tally) { t.Brought, t.ToCDN = brought, throughCDN(c) })
	if after := e.proofSize(network, now); after > before {
		e.log.Info("a way was stopped soon after it was taken for one that carries: those made on this network from now on are filled with more before they are taken", "it brought KB", brought>>10, "KB", after>>10)
	}
	return true
}

// noteLong notes that a way of c brought so much on network by when it held, or
// was lost: where that is more than any way is filled with, those like it are
// stopped soon no more.
func (e *Engine) noteLong(network string, chains []config.Chain, c config.Chain, brought uint64) {
	if c.OverDNS() || brought < transport.ProofMost {
		return
	}
	f := &e.freshTallies
	f.mu.Lock()
	defer f.mu.Unlock()
	tallies := e.freshLocked()[network]
	forget := func(t *Tally) {
		if t != nil && !t.Short.IsZero() {
			t.Short, t.Brought, t.ToCDN = time.Time{}, 0, false
			f.dirty = true
		}
	}
	if throughCDN(c) {
		for _, t := range tallies {
			if t.ToCDN {
				forget(t)
			}
		}
	}
	for _, o := range chains {
		if alike(o, c) {
			forget(tallies[o.Digest()])
		}
	}
}

// proofSize is with how much a way is filled on network before it is taken.
func (e *Engine) proofSize(network string, now time.Time) uint64 {
	f := &e.freshTallies
	f.mu.Lock()
	defer f.mu.Unlock()
	n := uint64(transport.ProofSize)
	for _, t := range e.freshLocked()[network] {
		if !t.wasShort(now) {
			continue
		}
		for n <= t.Brought && n < transport.ProofMost {
			n *= 2
		}
	}
	return n
}

// wasShort reports whether a way of the chain t is of was stopped soon after it
// was taken, lately.
func (t *Tally) wasShort(now time.Time) bool {
	return t != nil && !t.Short.IsZero() && now.Sub(t.Short) < shortFor
}

// shorts are those of chains a way like which was stopped soon after it was
// taken, on network, lately: of another profile too, where both go to a CDN; and those
// of whose kind each connection is known to be stopped after few packets.
func (e *Engine) shorts(network string, chains []config.Chain, now time.Time) map[int]bool {
	f := &e.freshTallies
	f.mu.Lock()
	tallies := e.freshLocked()[network]
	toCDN := false
	for _, t := range tallies {
		toCDN = toCDN || t.ToCDN && t.wasShort(now)
	}
	var stopped []config.Chain
	for _, c := range chains {
		if tallies[c.Digest()].wasShort(now) {
			stopped = append(stopped, c)
		}
	}
	f.mu.Unlock()
	out := map[int]bool{}
	for i, c := range chains {
		if toCDN && throughCDN(c) || slices.ContainsFunc(stopped, func(s config.Chain) bool { return alike(s, c) }) || e.stoppedAfter(network, c).Few() > 0 {
			out[i] = true
		}
	}
	return out
}

// alike reports whether what a network does to a way of a it mostly does to one
// of b: both go to a CDN over TCP, or both are of a kind, to the same server, however
// they begin there over TLS.
func alike(a, b config.Chain) bool {
	if throughCDN(a) && throughCDN(b) {
		return true
	}
	of := kindOf
	if roadOf(a) == straight && roadOf(b) == straight {
		of = func(c config.Chain) string { return c.Session.Type }
	}
	return !a.OverDNS() && !b.OverDNS() && of(a) == of(b) && a.Server() == b.Server()
}

// shortLast puts, of tries, those a way like which was stopped soon after it was
// taken on network after the others, the order otherwise kept: they would only
// be found to stop again. Those that can go over short connections there are before the
// others of which more than aheadOfShort are, or that failed there lately (goshort.go).
func (e *Engine) shortLast(network string, chains []config.Chain, tries []int, now time.Time) []int {
	short := e.shorts(network, chains, now)
	if len(short) == 0 {
		return tries
	}
	// The others, in their order; of those, the ones that did not fail there lately and the
	// ones that did.
	var others, well, failed []int
	var shorts, last, never []int
	for _, i := range tries {
		switch few := e.stoppedAfter(network, chains[i]).Few() > 0; {
		case few && e.shortable(network, chains[i]) != nil:
			shorts = append(shorts, i)
		case few:
			never = append(never, i) // nor can it go over short connections
		case short[i]:
			last = append(last, i)
		default:
			others = append(others, i)
			if e.tally(network, chains[i], now).score(0.5) < 0.5 {
				failed = append(failed, i)
			} else {
				well = append(well, i)
			}
		}
	}
	if len(shorts) > 0 {
		ahead := min(aheadOfShort, len(well))
		others = slices.Concat(well[:ahead], shorts, well[ahead:], failed)
	}
	return slices.Concat(others, last, never)
}
