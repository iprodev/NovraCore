// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Kin are the ways of one kind on one network, a kind being what they are on the wire,
// however each begins and whichever server it is to. Each learns of its own connections
// alone; but one of which none was stopped yet goes by the most that others of them were
// let carry, so that not each has to be stopped once to know that connections are.
type Kin struct {
	mu   sync.Mutex
	ways []*Limits
	// before is what a release that had one Limits for all of them learned (up to core
	// v0.98.0). That short connections were of no use then says nothing of any of them; that
	// the session went over them, that each may.
	before Learned
}

// NewKin returns the ways of a kind, before being what is known of all of them together.
func NewKin(before Learned) *Kin { return &Kin{before: before} }

// Of has l be one of k's, and its short connections tried in turn with those of turns. It is
// for before a way has l; it returns l.
func (l *Limits) Of(k *Kin, turns *Turns) *Limits {
	l.kin, l.turns = k, turns
	if !l.whole && !l.alone && l.at.IsZero() && k.before.Short && !k.before.Stale(time.Now()) {
		// The session went over short connections in the last run: it does from the start.
		l.short, l.shortDid = true, true
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.ways = append(k.ways, l)
	return l
}

// most is the most that ways of k other than l were let carry before one of theirs was
// stopped: after how many packets, fewer than Few; and after how long, and how many bytes,
// their connections are made anew. 0 where that is not known.
func (k *Kin) most(l *Limits, now time.Time) (few int, after time.Duration, bytes uint64) {
	if k == nil {
		return 0, 0, 0
	}
	k.mu.Lock()
	ways := slices.Clone(k.ways)
	k.mu.Unlock()
	if !k.before.Stale(now) {
		few, after, bytes = mostFew(k.before.Stops, now), k.before.After, k.before.Bytes
	}
	for _, o := range ways {
		if o == l {
			continue
		}
		o.mu.Lock()
		few, after, bytes = max(few, mostFew(o.stops, now)), max(after, o.after), max(bytes, o.bytes)
		o.mu.Unlock()
	}
	return few, after, bytes
}

// mostFew is after how many packets the network stopped the last of stops to be stopped, of
// those it stopped within learnedFor after fewer than Few.
func mostFew(stops []Stop, now time.Time) (few int) {
	for _, s := range stops {
		if n := s.packets(); n < Few && now.Sub(s.At) < learnedFor {
			few = max(few, n)
		}
	}
	return few
}

// Turns has the short connections of a network's ways be tried a while apart, once those of
// turnsFree ways one after another were of no use: where the network lets all of a device's
// connections have so much together, each try takes of what the others have.
type Turns struct {
	log *slog.Logger

	mu      sync.Mutex
	useless int       // ways in a row whose were of no use
	not     time.Time // before which those of no other are tried
}

const (
	turnsFree = 3
	turnsWait = time.Minute // twice as long each time after, turnsMost at the most
	turnsMost = 10 * time.Minute
)

// NewTurns returns the turns of the ways of a network.
func NewTurns(log *slog.Logger) *Turns {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Turns{log: log}
}

// may reports whether those of a way may be tried that were not seen to carry.
func (t *Turns) may(now time.Time) bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return !now.Before(t.not)
}

// failed notes that those of one more way were of no use; did, that those of one carry.
func (t *Turns) failed(now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.useless++; t.useless >= turnsFree {
		wait := min(turnsWait<<min(t.useless-turnsFree, 4), turnsMost)
		t.not = now.Add(wait)
		t.log.Info("short connections were of no use to one way after another: those of the next are tried after a while", "ways", t.useless, "after", wait.String())
	}
}

func (t *Turns) did() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.useless, t.not = 0, time.Time{}
}
