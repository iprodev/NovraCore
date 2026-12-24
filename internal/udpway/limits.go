// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Some networks let so many packets of a connection through, or carry it for
// so long, and then stop it without a word; and to them each of the server's
// ports, from each of the client's sockets, is a connection of its own. A way
// that can go on over another port (Hopper) then does better to leave each
// before it is stopped. How much one lets through is not known until one was
// stopped; from then on ports are left after a third of that.
const (
	// A port is left after a third of what the fewest let through of those
	// stopped within stopsFor: no fewer packets than afterLeast, no more than
	// afterMost.
	afterLeast = 5
	afterMost  = 64
	stopsFor   = time.Hour
	// Of a port stopped after fewer than stopLeast packets nothing is
	// learned, nor of one stopped after a third, or less, of what another
	// let through within passedFor: packets were lost there. One that let
	// stopMost through tells of no count.
	stopLeast = 8
	passedFor = time.Minute
	stopMost  = 400
	// A port stopped after livedLeast or more may have been stopped by time:
	// the next are used for half as long, at the most, between the two.
	livedLeast  = time.Second
	withinLeast = time.Second
	withinMost  = 30 * time.Second
	// After calmMoves ports left with none stopped they are left after twice
	// as much; where one alone was ever stopped, which may have been chance,
	// after calmMovesOnce. Once more than offAfter would be let through,
	// nothing is counted any more.
	calmMoves     = 64
	calmMovesOnce = 8
	offAfter      = 256
	// A connection that leaves more ports than this within a second is on a
	// network that lets so much through that it counts nothing: they are
	// left after twice as much at once.
	movesASecond = 20
	// learnedFor is how long what was learned stands.
	learnedFor = 24 * time.Hour
)

// Limits is what was learned, on one network, of how much a port lets
// through before the network stops it: after how much a way leaves one for
// the next. All the ways on the network have it together, as one that learned
// for itself would be stopped once more after each new connection. A nil
// Limits has learned nothing, and learns nothing.
type Limits struct {
	after  atomic.Int32 // packets, both ways together; 0: none are counted
	within atomic.Int64 // and how long a port is used at the most; 0: not bounded by this

	log  *slog.Logger
	keep func()

	mu    sync.Mutex
	stops []Stop
	known int // ports stopped, and learned from, since nothing was counted
	calm  int // ports left since the last of them, or since after last grew
	flows []*flow
}

// Stop is a port the network stopped: when, after how many packets, both
// ways together, and how long after its first.
type Stop struct {
	At      time.Time     `json:"at"`
	Packets int           `json:"packets"`
	Lived   time.Duration `json:"lived"`
}

// Learned is what Limits learned, to be kept between runs.
type Learned struct {
	After  int           `json:"after,omitempty"`
	Within time.Duration `json:"within,omitempty"`
	Stops  []Stop        `json:"stops,omitempty"`
	Known  int           `json:"known,omitempty"`
}

// Stale reports whether so long has passed since a port was last stopped
// that what was learned says nothing of now.
func (l Learned) Stale(now time.Time) bool {
	return len(l.Stops) == 0 || now.Sub(l.Stops[len(l.Stops)-1].At) >= learnedFor
}

// NewLimits returns a Limits that has learned what was kept, if that is not
// stale. keep, if not nil, is called each time something was learned.
func NewLimits(kept Learned, log *slog.Logger, keep func()) *Limits {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	l := &Limits{log: log, keep: keep}
	if !kept.Stale(time.Now()) {
		l.after.Store(int32(min(max(kept.After, 0), offAfter)))
		l.within.Store(int64(min(max(kept.Within, 0), withinMost)))
		l.stops, l.known = kept.Stops, kept.Known
	}
	return l
}

// Learned returns what l has learned.
func (l *Limits) Learned() Learned {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Learned{After: int(l.after.Load()), Within: time.Duration(l.within.Load()), Stops: slices.Clone(l.stops), Known: l.known}
}

// now is after how many packets, and after how long, a port is to be left; 0,
// not by that.
func (l *Limits) now() (after int, within time.Duration) {
	if l == nil {
		return 0, 0
	}
	return int(l.after.Load()), time.Duration(l.within.Load())
}

// began notes that packets go on f.
func (l *Limits) began(f *flow, now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.flows = slices.DeleteFunc(l.flows, func(f *flow) bool { return now.Sub(f.last()) >= passedFor })
	l.flows = append(l.flows, f)
}

// left notes that a port was left, not having been stopped; fast, that the
// connection has left more than movesASecond of them within the last second.
func (l *Limits) left(now time.Time, fast bool) {
	if after, within := l.now(); after == 0 && within == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calm++
	switch {
	case fast && l.after.Load() > 0:
		l.growLocked(now, false)
	case l.known == 1 && l.calm >= calmMovesOnce:
		l.growLocked(now, false)
	case l.calm >= calmMoves:
		l.growLocked(now, true)
	}
}

// growLocked has ports left after twice as much; held, for stopsFor after the
// last was stopped not after more than half of what the fewest let through.
// Under l.mu.
func (l *Limits) growLocked(now time.Time, held bool) {
	l.calm = 0
	fewest, shortest := l.leastLocked(now)
	was, within := l.now()
	after := 2 * was
	if held && fewest > 0 {
		after = max(min(after, fewest/2), was)
	}
	if after > offAfter {
		after = 0
	}
	if within *= 2; held && shortest > 0 {
		within = max(min(within, shortest/2), withinLeast)
	}
	if within >= withinMost {
		within = 0
	}
	l.setLocked(after, within)
}

// setLocked has ports left after so many packets, and so long. Under l.mu.
func (l *Limits) setLocked(after int, within time.Duration) {
	was, wasWithin := l.now()
	if after == was && within == wasWithin {
		return
	}
	l.after.Store(int32(after))
	l.within.Store(int64(within))
	switch {
	case after == 0 && within == 0:
		l.known = 0
		l.log.Info("the network stops the server's ports no more: they are left by time alone again")
	case was == 0 && wasWithin == 0:
		l.log.Info("the network stops each of the server's ports after a while: from now on each is left before", "after packets", after, "after", within.String())
	default:
		l.log.Debug("when the server's ports are left has changed", "after packets", after, "after", within.String())
	}
	if l.keep != nil {
		go l.keep()
	}
}

// leastLocked is what the fewest packets were that a port stopped within
// stopsFor let through, and the shortest one lived; 0 where none tells.
// Under l.mu.
func (l *Limits) leastLocked(now time.Time) (packets int, lived time.Duration) {
	for _, s := range l.stops {
		if now.Sub(s.At) >= stopsFor {
			continue
		}
		if s.Packets < stopMost && (packets == 0 || s.Packets < packets) {
			packets = s.Packets
		}
		if s.Lived >= livedLeast && (lived == 0 || s.Lived < lived) {
			lived = s.Lived
		}
	}
	return packets, lived
}

// stopped learns from f, a port the network stopped, that another answered at
// once: it returns false where nothing is to be learned of it, packets having
// been lost.
func (l *Limits) stopped(f *flow, packets int, lived time.Duration, now time.Time) bool {
	if packets < stopLeast {
		return false
	}
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, o := range l.flows {
		if o != f && now.Sub(o.last()) < passedFor && o.passed() >= 3*packets {
			return false
		}
	}
	l.stops = slices.DeleteFunc(l.stops, func(s Stop) bool { return now.Sub(s.At) >= stopsFor })
	l.stops = append(l.stops, Stop{At: now, Packets: packets, Lived: lived})
	l.known++
	l.calm = 0
	fewest, shortest := l.leastLocked(now)
	after, within := l.now()
	if packets < stopMost {
		after = min(max(fewest/3, afterLeast), afterMost)
	}
	if lived >= livedLeast {
		if within = max(shortest/2, withinLeast); within >= withinMost {
			within = 0
		}
	}
	if after == 0 && within == 0 {
		// Nothing to count by.
		l.known = 0
	}
	l.setLocked(after, within)
	return true
}
