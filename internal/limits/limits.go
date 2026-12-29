// SPDX-License-Identifier: AGPL-3.0-or-later

// Package limits is what was learned, on one network and of one way over TCP or HTTP/3, of
// how much the network lets a connection carry before it stops it without a word. Some stop
// each after so many packets, or so many bytes, or so long. Which of these it goes by is
// not known, and need not be: of a connection it stopped all three are, and one that is
// made anew at half of what the least were is made anew in time.
//
// Over HTTP/3 it is by time (ByTime): one after a second and a half, the next after three.
//
// Each way has its own: a way is one form, to one server. What the network does to one
// that shows its name it may not do to one that hides it, and where the one is of no use
// over short connections the other may be. Until a connection of its own was stopped a
// way goes by what others of its kind were let carry (Kin).
//
// (What goes over UDP has the like for its ports, package udpway.)
package limits

import (
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	// learnedFor is how long what was learned stands.
	learnedFor = 24 * time.Hour
	// A connection was stopped by chance, and nothing is learned of it, where
	// another carried more than passedTimes as much, by each of the three, within
	// passedFor: whichever the network went by, that one was let go farther.
	passedFor   = time.Hour
	passedTimes = 2
	// Where changedAfter are stopped so one after another, each after fewer packets than Few
	// or none after far more than another, and none of those made since was let go farther,
	// the network does otherwise than it did, and it was not by chance: what it let through
	// before says nothing any more.
	changedAfter = 3
	// Where chancesMost are stopped so while others are made anew in time, with no more
	// than calm of those between them, the network stops connections after no certain
	// amount: that they are made anew is no help, and for looseFor nothing is learned
	// there.
	chancesMost = 2
	looseFor    = 24 * time.Hour
	// A connection on which nothing had gone or come for idleMost when it was found
	// stopped tells nothing: neither when it was, nor that it was not for that.
	idleMost = 3 * time.Second
	// Few is fewer packets than a connection is made anew in time for: the server,
	// which does not know of the limit, sends as many at once.
	Few = 400
	// After calm connections made anew with none stopped the next goes on for grows
	// times as long; where one alone was ever stopped, which may have been chance,
	// after calmOnce. From half of what the least carried that is twice as much as it
	// did: where the network stops them, it stops that one well before, and it is
	// known at once, which one that is made anew just as it is stopped would not tell.
	// For heldFor after the last was stopped it stays at that half.
	calm     = 64
	calmOnce = 8
	grows    = 4
	heldFor  = time.Hour
	// Beyond offAfter there is nothing to be made anew for: connections are, after
	// so long, by themselves.
	offAfter = 20 * time.Minute
	// Where a connection is stopped after fewer than Few and no other way carries, the
	// session goes over short ones, each let go before (package short; GoShort). How far the
	// last shortKept went is kept, and whether they were stopped there all the same: the
	// next to fewest of those counts, but where more than shortFarther of the others went
	// farther for each that did not: that is by chance. (One stopped over a port that another
	// had a while before is not told of at all: the network may have counted on from there.)
	// Where what is left for one is not worth it the network goes by something else, by time
	// perhaps: none are tried again for the first of shortRests, and for the next each time
	// after. But once sooner, where after the first time a whole connection of the way was
	// stopped after shortMore times as many packets as they had been found to be: they were
	// judged by too few.
	shortKept    = 24
	shortFarther = 3
	shortMore    = 1.5
	// What making a connection takes is known of the last setupsKept, but for those that were
	// dear: made with nothing of an earlier one's to go on with, as the next one is. Where
	// dearMost in a row were, so is the next, whatever was thought.
	setupsKept = 8
	dearMost   = 3
	// stopsKept is how many of the connections stopped are kept, stopsLeft, how many of them
	// for the next run, beside those that carried the most and the least; and packetTakes how
	// many bytes a packet stands for where packets are not counted, both ways
	// together.
	stopsKept   = 16
	stopsLeft   = 4
	packetTakes = 650
)

// shortRests is for how long short connections of a way are not tried again after they were
// found to be of no use, the first time, the second, and so on.
var shortRests = [...]time.Duration{2 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour}

// Carried is how much a connection carried, both ways together, until something last
// came on it.
type Carried struct {
	Packets int           `json:"packets,omitempty"` // 0 where the system does not tell
	Bytes   uint64        `json:"bytes"`
	Lived   time.Duration `json:"lived"`
}

// Many is how many packets it carried, by its bytes where that is not known.
func (c Carried) Many() int { return c.packets() }

func (c Carried) packets() int {
	if c.Packets > 0 {
		return c.Packets
	}
	return int(c.Bytes / packetTakes)
}

// far reports whether c is more than passedTimes as much as o by each of the three.
func (c Carried) far(o Carried) bool {
	return c.packets() > passedTimes*o.packets() && c.Bytes > passedTimes*o.Bytes && c.Lived > passedTimes*o.Lived
}

// Stop is a connection the network stopped, and when.
type Stop struct {
	At time.Time `json:"at"`
	Carried
}

// Learned is what Limits learned, to be kept between runs.
type Learned struct {
	Stops []Stop `json:"stops,omitempty"`
	// After and Bytes are when a connection is made anew; Known, how many were
	// stopped since nothing was learned.
	After time.Duration `json:"after,omitempty"`
	Bytes uint64        `json:"bytes,omitempty"`
	Known int           `json:"known,omitempty"`
	// Loose is when the network was last seen to stop connections after no certain
	// amount.
	Loose time.Time `json:"loose,omitzero"`
	// Short: the session goes over short connections; Fewer, after how few packets the
	// network stops one by those, where that is fewer than is known of others; and NoShort,
	// until when there are to be none.
	Short   bool      `json:"short,omitempty"`
	Fewer   int       `json:"fewer,omitempty"`
	NoShort time.Time `json:"no_short,omitzero"`
	// Rests is how often in a row there were to be none; Judged, after how many packets the
	// network stopped one when that was found, and Sooner, that they were tried again before
	// the first rest was over.
	Rests  int  `json:"rests,omitempty"`
	Judged int  `json:"judged,omitempty"`
	Sooner bool `json:"sooner,omitempty"`
	// Alone: what is known of others of the kind says nothing of the way (Kin).
	Alone bool `json:"alone,omitempty"`
	// Setup is how many packets making a connection of the way takes (Setup).
	Setup int `json:"setup,omitempty"`
	// Usual is till when short connections begin with the usual hello, the smaller one having
	// had no answer (Hellos).
	Usual time.Time `json:"usual,omitzero"`
	// At is when that of the short ones was learned last, or that one carried on (Opened).
	At time.Time `json:"at,omitzero"`
}

// shortOne is a short connection that is over: how many packets went and came on it, and
// whether the network had stopped it.
type shortOne struct {
	packets int
	stopped bool
}

// Last is when any of it was learned last.
func (l Learned) Last() time.Time {
	last := later(l.Loose, l.At)
	if n := len(l.Stops); n > 0 {
		last = later(last, l.Stops[n-1].At)
	}
	return last
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Stale reports whether so long has passed since a connection was last stopped that
// what was learned says nothing of now.
func (l Learned) Stale(now time.Time) bool { return now.Sub(l.Last()) >= learnedFor }

// Limits is what was learned of one way. A nil Limits has learned nothing, and learns
// nothing.
type Limits struct {
	log   *slog.Logger
	keep  func()
	kin   *Kin   // the ways of its kind on the network; nil: it goes by its own alone
	turns *Turns // of all ways there that short connections are tried of; nil: none waits
	// hellos is how short connections begin there; nil: as any do.
	hellos *Hellos

	mu    sync.Mutex
	stops []Stop // the last, the oldest first
	after time.Duration
	bytes uint64
	known int // how many were stopped, since nothing was learned
	calm  int // how many were made anew since the last of them, or since after last grew
	// chances are how many were stopped by chance while others were made anew in time, and
	// since how many of those the first was; loose is Learned.Loose.
	chances, sinceChance int
	loose                time.Time
	// short, fewer, noShort, rests, judged, sooner and at are Learned's, and lately the last
	// short connections.
	short   bool
	fewer   int
	noShort time.Time
	rests   int
	judged  int
	sooner  bool
	at      time.Time
	lately  []shortOne
	// setups are how many packets making each of the last connections took that were not dear,
	// and dears, how many were since, one after another (Made); setup is what the last run
	// had of it.
	setups []int
	dears  int
	setup  int
	// shortDid is that short connections were seen to carry (ShortDid), in this run or, the
	// session having gone over them, in the last.
	shortDid bool
	// alone: what others of its kind did says nothing of the way any more. One of its own
	// connections was stopped, or carried on where theirs were.
	alone bool
	// whole: the way never goes over short connections (Whole).
	whole bool
	usual time.Time // Learned.Usual
	// By time (bytime.go): suspects are those that may have been stopped; trying, that one
	// goes on for longer to see whether it is, grown, how many did so, and tries, how often
	// one was stopped at that.
	byTime   bool
	suspects []suspect
	trying   bool
	grown    int
	tries    int
	soonest  time.Time // since when each is to be let go as soon as can be; zero while none is
	// live are the connections there are, and passed how much each of those carried that
	// ended within passedFor; odd are those of passedFor that were stopped by chance, as it
	// seemed, or where the network goes by nothing. What one carried that was made no later
	// than before says nothing: the network did otherwise then (changedAfter).
	live   map[*Conn]struct{}
	passed []ended
	odd    []ended
	before time.Time
	// changed is closed when after or bytes change, and another put in its place.
	changed chan struct{}
	// told are when the last of those stopped were made: each is told of once, though
	// the way and the engine may both have found it stopped.
	told []time.Time
	// anew and again are how many connections were made anew before they were stopped,
	// and how many were stopped since something was learned, that nobody was told of.
	anew, again int
}

// ended is a connection that is no more: when it was made, and Stop's When it ended.
type ended struct {
	made time.Time
	Stop
}

// Conn is a connection there is.
type Conn struct {
	of      *Limits
	made    time.Time
	carried func() Carried
}

// New returns a Limits that has learned what was kept, if that is not stale. keep,
// if not nil, is called each time something was learned.
func New(kept Learned, log *slog.Logger, keep func()) *Limits {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	l := &Limits{log: log, keep: keep, live: map[*Conn]struct{}{}, changed: make(chan struct{})}
	if !kept.Stale(time.Now()) {
		l.stops = kept.Stops[max(0, len(kept.Stops)-stopsKept):]
		l.known = max(kept.Known, 1)
		l.after, l.bytes, l.loose = min(max(kept.After, 0), offAfter), kept.Bytes, kept.Loose
		l.short, l.fewer, l.noShort = kept.Short, max(kept.Fewer, 0), kept.NoShort
		l.rests, l.judged, l.sooner, l.at = max(kept.Rests, 0), kept.Judged, kept.Sooner, kept.At
		l.setup, l.usual = max(kept.Setup, 0), kept.Usual
		l.shortDid, l.alone = l.short, kept.Alone || len(l.stops) > 0
		if !slices.ContainsFunc(l.stops, func(s Stop) bool { return time.Since(s.At) < learnedFor }) {
			l.stops, l.known, l.after, l.bytes, l.alone = nil, 0, 0, 0, kept.Alone
		}
	}
	return l
}

// Whole has the session never go over short connections of the way: what was learned of those
// before, by a release that let it, is forgotten. How much one carries is learned as of any.
// It is for before a way has l; it returns l.
func (l *Limits) Whole() *Limits {
	l.whole = true
	l.short, l.shortDid, l.fewer, l.lately = false, false, 0, nil
	l.noShort, l.rests, l.judged, l.sooner = time.Time{}, 0, 0, false
	return l
}

// Learned returns what l has learned.
func (l *Limits) Learned() Learned {
	l.mu.Lock()
	defer l.mu.Unlock()
	mid, _ := l.setupLocked()
	return Learned{Stops: l.stopsLeftLocked(), After: l.after, Bytes: l.bytes, Known: l.known, Loose: l.loose,
		Short: l.short, Fewer: l.fewer, NoShort: l.noShort, Rests: l.rests, Judged: l.judged, Sooner: l.sooner, Alone: l.alone, Setup: mid, Usual: l.usual, At: l.at}
}

// Made notes that making a connection of the way took so many packets, and that the next is
// thought to take next: fewer, where it goes on with what this one was given.
func (l *Limits) Made(packets, next int) {
	if l == nil || packets <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if next < packets {
		if l.dears++; l.dears < dearMost {
			if len(l.setups) == 0 && l.setup == 0 {
				l.setup = max(next, 1)
			}
			return
		}
		if l.dears == dearMost {
			l.setups = nil // what the others took says nothing of these
		}
	} else {
		if l.dears >= dearMost {
			l.setups = nil
		}
		l.dears = 0
	}
	l.setups = append(l.setups, packets)
	l.setups = l.setups[max(0, len(l.setups)-setupsKept):]
}

// Setup is how many packets making the next connection of the way takes: as the one in the
// middle of the last did, and the least of these; 0, that is not known. known is by how many
// of them it goes.
func (l *Limits) Setup() (mid, least, known int) {
	if l == nil {
		return 0, 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	mid, least = l.setupLocked()
	return mid, least, len(l.setups)
}

func (l *Limits) setupLocked() (mid, least int) {
	if len(l.setups) == 0 {
		return l.setup, l.setup
	}
	in := slices.Sorted(slices.Values(l.setups))
	return in[len(in)/2], in[0]
}

// stopsLeftLocked are those of the stops that are kept for the next run: the last, and of
// those before the ones that say the most and the least. Under l.mu.
func (l *Limits) stopsLeftLocked() []Stop {
	n := max(0, len(l.stops)-stopsLeft)
	most, fewest, shortest := 0, 0, 0
	for i, s := range l.stops[:n] {
		if s.packets() < Few && (s.packets() > l.stops[most].packets() || l.stops[most].packets() >= Few) {
			most = i
		}
		if s.packets() < l.stops[fewest].packets() {
			fewest = i
		}
		if s.Lived < l.stops[shortest].Lived {
			shortest = i
		}
	}
	var out []Stop
	for i, s := range l.stops {
		if i >= n || i == most || i == fewest || i == shortest {
			out = append(out, s)
		}
	}
	return out
}

// Carries notes a connection made at made, of which carried says how much it has
// carried so far; End, that it is no more.
func (l *Limits) Carries(made time.Time, carried func() Carried) *Conn {
	if l == nil {
		return nil
	}
	c := &Conn{of: l, made: made, carried: carried}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.live[c] = struct{}{}
	return c
}

// End notes that c is no more, last being how much it carried.
func (c *Conn) End(last Carried) {
	if c == nil {
		return
	}
	l, now := c.of, time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.live, c)
	// Of those made no later that carried no more than another by any of the three one is
	// enough.
	l.passed = slices.DeleteFunc(l.passed, func(s ended) bool {
		return now.Sub(s.At) >= passedFor || !s.made.After(c.made) && s.packets() <= last.packets() && s.Bytes <= last.Bytes && s.Lived <= last.Lived
	})
	l.passed = append(l.passed, ended{c.made, Stop{At: now, Carried: last}})
}

// Renew is when a connection is to be made anew: once it is so old, or has carried so
// many bytes; 0, not by that. changed is closed when that is another by what the way
// itself did.
func (l *Limits) Renew() (after time.Duration, bytes uint64, changed <-chan struct{}) {
	if l == nil {
		return 0, 0, nil
	}
	l.mu.Lock()
	after, bytes, changed = l.after, l.bytes, l.changed
	alone := l.alone
	l.mu.Unlock()
	if !alone && after == 0 && bytes == 0 {
		_, after, bytes = l.kin.most(l, time.Now())
	}
	return after, bytes, changed
}

// Trying reports whether a connection now goes on for longer than half of what the least
// carried that was stopped (growLocked), to see whether the network stops it still. Where
// it does it is to be so before another is made in its place, or nobody knows.
func (l *Limits) Trying() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byTime {
		return l.trying
	}
	least := l.leastLocked(time.Now(), learnedFor)
	return least.Lived > 0 && l.after > max(least.Lived/2, 1)
}

// Stopped learns from a connection, made at made, that the network stopped, and not the
// line, having carried so much; nothing had gone or come on it for idle when what was not
// answered went. It reports whether anything is learned of it: not where it was stopped by
// chance, or idle.
func (l *Limits) Stopped(made time.Time, idle time.Duration, s Carried) bool {
	if l == nil || idle >= idleMost {
		return false
	}
	now := time.Now()
	others := l.carriedBy(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if slices.ContainsFunc(l.told, made.Equal) {
		return false
	}
	l.told = append(l.told[max(0, len(l.told)-stopsKept):], made)
	if l.byTime {
		l.stoppedByTime(made, s, now)
		return true
	}
	this := ended{made, Stop{At: now, Carried: s}}
	if last, chance := l.farthest(others, this); chance || now.Sub(l.loose) < looseFor {
		l.odd = append(l.odd, this)
		if l.oddLocked(others, last, now) {
			return true
		}
		if chance {
			l.chanceLocked(now)
		}
		return false
	}
	l.learnLocked(this.Stop)
	l.keepLocked()
	return true
}

// Otherwise is for where the network was seen to stop the connections of one way after another
// since at: it does otherwise than it did, and what those of the way carried that were made
// before says nothing any more, nor that it went by nothing. Of those since that were stopped
// by chance, as it seemed, it is learned; Otherwise reports whether there were any.
func (l *Limits) Otherwise(at time.Time) bool {
	if l == nil {
		return false
	}
	now := time.Now()
	others := l.carriedBy(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byTime {
		return false
	}
	before := at.Add(-1)
	return l.otherwiseLocked(l.alike(others, before), before, now)
}

// carriedBy is what the connections of the way carried that there are, and those that ended
// within passedFor.
func (l *Limits) carriedBy(now time.Time) []ended {
	l.mu.Lock()
	others := slices.Clone(l.passed)
	live := slices.Collect(maps.Keys(l.live))
	l.mu.Unlock()
	// What a connection carries is asked with nothing held: it is held itself as it is
	// noted here (Carries).
	for _, c := range live {
		others = append(others, ended{c.made, Stop{At: now, Carried: c.carried()}})
	}
	return slices.DeleteFunc(others, func(o ended) bool { return now.Sub(o.At) >= passedFor })
}

// farthest reports whether one of others was let go farther than s, one that was stopped, so
// that s was by chance; and when the last of those was made. One that was stopped after few
// packets itself does not say so. Under l.mu.
func (l *Limits) farthest(others []ended, s ended) (last time.Time, chance bool) {
	for _, o := range others {
		if o.made.Equal(s.made) || !o.made.After(l.before) || !o.far(s.Carried) || o.packets() < Few && slices.ContainsFunc(l.told, o.made.Equal) {
			continue
		}
		if chance = true; o.made.After(last) {
			last = o.made
		}
	}
	return last, chance
}

// alike are those of l.odd made after last, but for those than which one was let go farther that
// was made since then too. Under l.mu.
func (l *Limits) alike(others []ended, last time.Time) (out []ended) {
	for _, s := range l.odd {
		since, _ := l.farthest(others, s)
		if at, _ := l.farthest(l.odd, s); at.After(since) {
			since = at
		}
		if s.made.After(last) && !since.After(last) {
			out = append(out, s)
		}
	}
	return out
}

// oddLocked reports whether the newest of l.odd is one of changedAfter alike made after last,
// when the last was that was let go farther than it: the network does otherwise, and they are
// learned of. Where it was found to go by nothing before the first of them it takes twice as
// many. Under l.mu.
func (l *Limits) oddLocked(others []ended, last, now time.Time) bool {
	l.odd = slices.DeleteFunc(l.odd, func(s ended) bool { return now.Sub(s.At) >= passedFor })
	alike := l.alike(others, last)
	if len(alike) == 0 {
		return false
	}
	need := changedAfter
	if now.Sub(l.loose) < looseFor && l.loose.Before(alike[0].At) {
		need *= 2
	}
	return len(alike) >= need && l.otherwiseLocked(alike, last, now)
}

// otherwiseLocked learns of stops, now that the network does otherwise than when those were
// made that were made no later than before; it reports whether there are any. Under l.mu.
func (l *Limits) otherwiseLocked(stops []ended, before, now time.Time) bool {
	if before.After(l.before) {
		l.before = before
	}
	l.passed = slices.DeleteFunc(l.passed, func(s ended) bool { return !s.made.After(l.before) })
	l.loose, l.chances, l.odd = time.Time{}, 0, nil
	if len(stops) == 0 {
		return false
	}
	l.log.Info("the network lets connections carry less than it did", "stopped so", len(stops))
	for _, s := range stops {
		l.learnLocked(s.Stop)
	}
	l.keepLocked()
	return true
}

// learnLocked learns of s, a connection that was stopped. Under l.mu.
func (l *Limits) learnLocked(s Stop) {
	now := s.At
	if len(l.stops) > 0 {
		l.again++
	}
	l.alone = true
	if n := s.packets(); l.rests == 1 && !l.sooner && now.Before(l.noShort) && n < Few && float64(n) >= shortMore*float64(l.judged) {
		l.sooner, l.noShort, l.stops = true, time.Time{}, nil
		l.log.Info("a connection was let carry more than short ones were judged by: they are tried once more", "after packets", n, "judged by", l.judged)
	}
	l.stops = slices.DeleteFunc(l.stops, func(s Stop) bool { return now.Sub(s.At) >= learnedFor })
	l.stops = append(l.stops, s)
	l.stops = l.stops[max(0, len(l.stops)-stopsKept):]
	l.known++
	l.calm = 0
	if s.packets() >= Few {
		least := l.leastLocked(now, learnedFor)
		l.setLocked(max(least.Lived/2, 1), max(least.Bytes/2, 1))
	}
}

// chanceLocked notes that a connection was stopped by chance. Under l.mu.
func (l *Limits) chanceLocked(now time.Time) {
	if l.after == 0 && l.bytes == 0 {
		return
	}
	if l.chances == 0 {
		l.sinceChance = 0
	}
	if l.chances++; l.chances >= chancesMost {
		l.log.Info("the network stops connections after no certain amount: they are made anew by their age alone again")
		l.loose = now
		l.setLocked(0, 0)
	}
}

// leastLocked is the least of each that those carried that were stopped within d, after
// Few packets or more. Under l.mu.
func (l *Limits) leastLocked(now time.Time, d time.Duration) (least Carried) {
	first := true
	for _, s := range l.stops {
		if s.packets() < Few || now.Sub(s.At) >= d {
			continue
		}
		if first {
			first, least = false, s.Carried
		}
		least = Carried{Packets: min(least.packets(), s.packets()), Bytes: min(least.Bytes, s.Bytes), Lived: min(least.Lived, s.Lived)}
	}
	return least
}

// others is after how few packets the network stopped connections of others of the kind, the
// most of it, where none of this way's was stopped yet, and no more is known of it; else 0.
// Not under l.mu.
func (l *Limits) others(now time.Time) int {
	l.mu.Lock()
	alone := l.alone
	l.mu.Unlock()
	if alone {
		return 0
	}
	few, _, _ := l.kin.most(l, now)
	return few
}

// fewLocked is after how few packets the network stops a connection, fewer than Few, by
// those of the way itself or else as others says; 0 where it is not known to. Under l.mu.
func (l *Limits) fewLocked(now time.Time, others int) (few int) {
	for _, s := range l.stops {
		if n := s.packets(); n < Few && now.Sub(s.At) < learnedFor && (few == 0 || n < few) {
			few = n
		}
	}
	if few == 0 {
		few = others
	}
	if few == 0 || l.fewer == 0 {
		return few
	}
	return min(few, l.fewer)
}

// Few is after how few packets the network stops a connection, fewer than Few; 0 where it
// is not known to, or it was found that to go over short ones is no help.
func (l *Limits) Few() int {
	if l == nil {
		return 0
	}
	return l.few(l.others(time.Now()))
}

// FewOwn is Few by the way's own connections alone.
func (l *Limits) FewOwn() int {
	if l == nil {
		return 0
	}
	return l.few(0)
}

func (l *Limits) few(others int) int {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byTime || now.Before(l.noShort) {
		return 0
	}
	return l.fewLocked(now, others)
}

// MayGoShort reports whether the session may go over short connections of the way, where
// connections are known to be stopped after few packets: those that were seen to carry, and
// others in their turn (Turns); never of one that is not to (Whole).
func (l *Limits) MayGoShort() bool {
	if l == nil || l.whole || l.Few() == 0 {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.short || l.turns.may(now)
}

// GoShort has the session go over short connections from now on, where it may; no other way
// is known to carry it. It reports whether it is to.
func (l *Limits) GoShort() bool {
	if !l.MayGoShort() {
		return false
	}
	few := l.Few()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.short {
		l.short, l.at = true, time.Now()
		l.log.Info("the network stops each connection after few packets, and no other way carries: the session goes over short ones, each let go before", "packets", few)
		l.changedLocked()
	}
	return true
}

// Short reports whether the session is to go over short connections, and after how many
// packets the network stops one; Renew's changed tells when that changes.
func (l *Limits) Short() (packets int, on bool) {
	if l == nil {
		return 0, false
	}
	now := time.Now()
	others := l.others(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.short {
		return 0, false
	}
	packets = l.fewLocked(now, others)
	return packets, packets > 0
}

// ShortNew reports whether the session is to go over short connections that were not seen to
// carry yet; ShortDid notes that they were.
func (l *Limits) ShortNew() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.short && !l.shortDid
}

// ShortDid is said with ShortNew.
func (l *Limits) ShortDid() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.shortDid = l.short; l.short {
		l.rests, l.sooner = 0, false
		l.turns.did()
	}
}

// ShortOver notes that a short connection is over, on which so many packets went and came;
// stopped, that the network had stopped it there, before all that was put on it came.
func (l *Limits) ShortOver(packets int, stopped bool) {
	if l == nil || packets <= 0 {
		return
	}
	now := time.Now()
	others := l.others(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.noShort) {
		return // one that was there yet when they were judged (NoShort): to be known anew then
	}
	l.lately = append(l.lately, shortOne{packets, stopped})
	l.lately = l.lately[max(0, len(l.lately)-shortKept):]
	if !stopped {
		return
	}
	was, n := l.fewLocked(now, others), l.latelyFewLocked()
	if n == 0 || was > 0 && n >= was {
		return
	}
	l.fewer, l.at = n, now
	l.log.Debug("the network stops short connections too: each is to carry less", "packets", n, "before", was)
	l.keepLocked()
}

// ShortStopped reports whether short connections were found to be stopped as well, after
// fewer packets than was known of whole ones.
func (l *Limits) ShortStopped() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fewer > 0
}

// NoShortFor is for how long there are to be no short connections, from when that was found
// (shortRests); 0 where there may be.
func (l *Limits) NoShortFor() time.Duration {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !time.Now().Before(l.noShort) {
		return 0
	}
	return shortRests[min(max(l.rests, 1), len(shortRests))-1]
}

// Useless reports whether the network stops each of the way's connections after a little, and
// short ones were of no use lately either: another way is to be looked for.
func (l *Limits) Useless() bool {
	if l == nil {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.noShort) {
		return false
	}
	return l.byTime || l.fewLocked(now, 0) > 0
}

// NoShorts reports whether short connections were found to be stopped as well, however
// little each carries, and are left for a while (NoShort).
func (l *Limits) NoShorts() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return time.Now().Before(l.noShort)
}

// latelyFewLocked is after how few packets the network stops a connection, by the short ones
// there were lately; 0 where they do not tell. Under l.mu.
func (l *Limits) latelyFewLocked() int {
	var stops []int
	for _, o := range l.lately {
		if o.stopped {
			stops = append(stops, o.packets)
		}
	}
	slices.Sort(stops)
	for k := 1; k < len(stops); k++ {
		farther := 0
		for _, o := range l.lately {
			if o.packets > stops[k] {
				farther++
			}
		}
		if farther <= shortFarther*(k+1) {
			return stops[k]
		}
	}
	return 0
}

// NoShort has the session go over short connections of the way no more for a while
// (shortRests): they were tried, and what is left for one is not worth it.
func (l *Limits) NoShort() { l.noShorts(true) }

// NotWorth is NoShort where they need not be tried to know that: the next of another way
// does not wait for it (Turns).
func (l *Limits) NotWorth() { l.noShorts(false) }

func (l *Limits) noShorts(tried bool) {
	now := time.Now()
	others := l.others(now)
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.noShort) {
		return // said so
	}
	rest := shortRests[min(l.rests, len(shortRests)-1)]
	l.judged = l.fewLocked(now, others)
	l.rests++
	l.noShort, l.fewer, l.lately, l.shortDid, l.at = now.Add(rest), 0, nil, false, now
	if l.short {
		l.short = false
		l.log.Info("short connections of the way are stopped as well, however little each carries: the network goes by something else, and it goes over a connection as before", "for", rest.String())
	}
	if tried {
		l.turns.failed(now)
	}
	l.changedLocked()
}

// Opened notes that a connection carried far more than one was stopped after: what was
// learned is forgotten.
func (l *Limits) Opened(packets int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.short {
		l.log.Info("a connection carries on: the network does not stop them any more, and the session goes over one again", "after packets", packets)
	}
	l.short, l.fewer, l.lately, l.stops, l.known = false, 0, nil, nil, 0
	l.after, l.bytes = 0, 0
	l.rests, l.sooner, l.noShort = 0, false, time.Time{}
	l.alone, l.at = true, time.Now()
	l.changedLocked()
}

// changedLocked tells of a change, and keeps it. Under l.mu.
func (l *Limits) changedLocked() {
	close(l.changed)
	l.changed = make(chan struct{})
	l.keepLocked()
}

// Anew notes that a connection was made anew, by what was learned, and had not been
// stopped.
func (l *Limits) Anew() {
	if l == nil {
		return
	}
	now := time.Now()
	after, bytes, _ := l.Renew()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.anew++
	if !l.alone && (after > 0 || bytes > 0) {
		// It was let be as long as others of its kind were not: from here on it goes by its own.
		l.alone, l.after, l.bytes, l.known, l.calm = true, after, bytes, 1, 0
		if l.byTime {
			l.stops = []Stop{{At: now, Carried: Carried{Lived: 2 * after}}}
		}
	}
	if l.byTime {
		l.anewByTime(now)
		return
	}
	if l.after == 0 && l.bytes == 0 {
		return
	}
	if l.sinceChance++; l.sinceChance > calm {
		l.chances = 0
	}
	switch l.calm++; {
	case l.known == 1 && l.calm >= calmOnce:
		l.growLocked(now, false)
	case l.calm >= calm:
		l.growLocked(now, true)
	}
}

// growLocked has connections made anew after grows times as much; held, not after more
// than half of what the least of those stopped lately carried. Under l.mu.
func (l *Limits) growLocked(now time.Time, held bool) {
	l.calm = 0
	after, bytes := grows*l.after, grows*l.bytes
	if least := l.leastLocked(now, heldFor); held && least.Lived > 0 {
		after, bytes = max(min(after, least.Lived/2), l.after), max(min(bytes, least.Bytes/2), l.bytes)
	}
	if after >= offAfter {
		after, bytes = 0, 0
	}
	l.setLocked(after, bytes)
}

// setLocked has connections made anew after so long, and so many bytes. Under l.mu.
func (l *Limits) setLocked(after time.Duration, bytes uint64) {
	now := time.Now()
	was, wasBytes := l.after, l.bytes
	if after == was && bytes == wasBytes {
		return
	}
	l.after, l.bytes = after, bytes
	defer l.changedLocked()
	switch {
	case after == 0:
		if l.known, l.stops, l.calm, l.chances = 0, nil, 0, 0; now.Sub(l.loose) < looseFor {
			break
		}
		l.log.Info("the network stops connections no more: they are made anew by their age alone again")
	case was == 0:
		l.log.Info("the network stops a connection after a while: from now on each is made anew before", "after", after.Round(100*time.Millisecond).String(), "KB", bytes>>10)
	default:
		l.log.Debug("when connections are made anew has changed", "after", after.Round(100*time.Millisecond).String(), "KB", bytes>>10)
	}
}

func (l *Limits) keepLocked() {
	if l.keep != nil {
		go l.keep()
	}
}

// Told is what a report has of it.
type Told struct {
	// Least is the least a connection carried that was stopped: 0 for none.
	Least Carried
	// Anew is how many were made anew before that since it was last told, and Again
	// how many were stopped all the same.
	Anew, Again int
}

// Tell is what a report has of it, and what it was not told of before.
func (l *Limits) Tell() (t Told) {
	if l == nil {
		return t
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, s := range l.stops {
		if now.Sub(s.At) >= learnedFor {
			continue
		}
		if t.Least == (Carried{}) || i == 0 {
			t.Least = Carried{Packets: s.packets(), Bytes: s.Bytes, Lived: s.Lived}
		}
		t.Least = Carried{Packets: min(t.Least.Packets, s.packets()), Bytes: min(t.Least.Bytes, s.Bytes), Lived: min(t.Least.Lived, s.Lived)}
	}
	t.Anew, t.Again = l.anew, l.again
	l.anew, l.again = 0, 0
	return t
}
