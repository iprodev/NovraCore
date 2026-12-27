// SPDX-License-Identifier: AGPL-3.0-or-later

// Package limits is what was learned, on one network and of one kind of way over
// TCP, of how much the network lets a connection carry before it stops it without a
// word. Some stop each after so many packets, or so many bytes, or so long. Which of
// these it goes by is not known, and need not be: of a connection it stopped all three
// are, and one that is made anew at half of what the least were is made anew in time.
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
	// farther for each that did not, or as far less a shortNear-th and were not stopped. (One
	// that goes over a port of one that was stopped, or that went far, is stopped sooner than
	// it would be: a few in a hundred are. XHTTP's are all let go at half of what the network
	// lets through, so that none goes farther than those.) Where
	// what is left for one is not worth it the network goes by something else, by time
	// perhaps: none are tried again for shortRest.
	shortKept    = 24
	shortFarther = 3
	shortNear    = 7
	shortRest    = time.Hour
	// stopsKept is how many of the connections stopped are kept, and packetTakes how
	// many bytes a packet stands for where packets are not counted, both ways
	// together.
	stopsKept   = 16
	packetTakes = 650
)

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
}

// shortOne is a short connection that is over: how many packets went and came on it, and
// whether the network had stopped it.
type shortOne struct {
	packets int
	stopped bool
}

// Stale reports whether so long has passed since a connection was last stopped that
// what was learned says nothing of now.
func (l Learned) Stale(now time.Time) bool {
	return (len(l.Stops) == 0 || now.Sub(l.Stops[len(l.Stops)-1].At) >= learnedFor) && now.Sub(l.Loose) >= looseFor
}

// Limits is what was learned. All the ways of the kind on the network have it
// together. A nil Limits has learned nothing, and learns nothing.
type Limits struct {
	log  *slog.Logger
	keep func()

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
	// short, fewer and noShort are Learned's, and lately the last short connections.
	short   bool
	fewer   int
	noShort time.Time
	lately  []shortOne
	// shortDid is that short connections were seen to carry (ShortDid), in this run or, the
	// session having gone over them, in the last.
	shortDid bool
	// live are the connections there are, and passed how much each of those carried
	// that ended within passedFor.
	live   map[*Conn]struct{}
	passed []Stop
	// changed is closed when after or bytes change, and another put in its place.
	changed chan struct{}
	// told are when the last of those stopped were made: each is told of once, though
	// the way and the engine may both have found it stopped.
	told []time.Time
	// anew and again are how many connections were made anew before they were stopped,
	// and how many were stopped since something was learned, that nobody was told of.
	anew, again int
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
		l.shortDid = l.short
	}
	return l
}

// Learned returns what l has learned.
func (l *Limits) Learned() Learned {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Learned{Stops: slices.Clone(l.stops), After: l.after, Bytes: l.bytes, Known: l.known, Loose: l.loose,
		Short: l.short, Fewer: l.fewer, NoShort: l.noShort}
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
	// Of those that carried no more than another by any of the three one is enough.
	l.passed = slices.DeleteFunc(l.passed, func(s Stop) bool {
		return now.Sub(s.At) >= passedFor || s.packets() <= last.packets() && s.Bytes <= last.Bytes && s.Lived <= last.Lived
	})
	l.passed = append(l.passed, Stop{At: now, Carried: last})
}

// Renew is when a connection is to be made anew: once it is so old, or has carried so
// many bytes; 0, not by that. changed is closed when that is another.
func (l *Limits) Renew() (after time.Duration, bytes uint64, changed <-chan struct{}) {
	if l == nil {
		return 0, 0, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.after, l.bytes, l.changed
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
	l.mu.Lock()
	others := slices.Clone(l.passed)
	live := slices.Collect(maps.Keys(l.live))
	l.mu.Unlock()
	// What a connection carries is asked with nothing held: it is held itself as it is
	// noted here (Carries).
	for _, c := range live {
		if !c.made.Equal(made) {
			others = append(others, Stop{At: now, Carried: c.carried()})
		}
	}
	chance := slices.ContainsFunc(others, func(o Stop) bool { return now.Sub(o.At) < passedFor && o.far(s) })
	l.mu.Lock()
	defer l.mu.Unlock()
	if slices.ContainsFunc(l.told, made.Equal) {
		return false
	}
	l.told = append(l.told[max(0, len(l.told)-stopsKept):], made)
	if chance {
		l.chanceLocked(now)
	}
	if chance || now.Sub(l.loose) < looseFor {
		return false
	}
	if len(l.stops) > 0 {
		l.again++
	}
	l.stops = slices.DeleteFunc(l.stops, func(s Stop) bool { return now.Sub(s.At) >= learnedFor })
	l.stops = append(l.stops, Stop{At: now, Carried: s})
	l.stops = l.stops[max(0, len(l.stops)-stopsKept):]
	l.known++
	l.calm = 0
	if s.packets() >= Few {
		least := l.leastLocked(now, learnedFor)
		l.setLocked(max(least.Lived/2, 1), max(least.Bytes/2, 1))
	}
	l.keepLocked()
	return true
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

// fewLocked is after how few packets the network stops a connection, fewer than Few; 0
// where it is not known to. Under l.mu.
func (l *Limits) fewLocked(now time.Time) (few int) {
	for _, s := range l.stops {
		if n := s.packets(); n < Few && now.Sub(s.At) < learnedFor && (few == 0 || n < few) {
			few = n
		}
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
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.noShort) {
		return 0
	}
	return l.fewLocked(now)
}

// GoShort has the session go over short connections from now on, where connections are
// known to be stopped after few packets; no other way is known to carry it. It reports
// whether it is to.
func (l *Limits) GoShort() bool {
	if l == nil {
		return false
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	few := l.fewLocked(now)
	if few == 0 || now.Before(l.noShort) {
		return false
	}
	if !l.short {
		l.short = true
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
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.short {
		return 0, false
	}
	packets = l.fewLocked(time.Now())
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
	l.shortDid = l.short
}

// ShortOver notes that a short connection is over, on which so many packets went and came;
// stopped, that the network had stopped it there, before all that was put on it came.
func (l *Limits) ShortOver(packets int, stopped bool) {
	if l == nil || packets <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lately = append(l.lately, shortOne{packets, stopped})
	l.lately = l.lately[max(0, len(l.lately)-shortKept):]
	if !stopped {
		return
	}
	was, n := l.fewLocked(time.Now()), l.latelyFewLocked()
	if n == 0 || was > 0 && n >= was {
		return
	}
	l.fewer = n
	l.log.Debug("the network stops short connections too: each is to carry less", "packets", n, "before", was)
	l.keepLocked()
}

// ShortStopped reports whether short connections were found to be stopped as well, after
// fewer packets than was known of others.
func (l *Limits) ShortStopped() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.fewer > 0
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
			if o.packets > stops[k] || !o.stopped && o.packets >= stops[k]-stops[k]/shortNear {
				farther++
			}
		}
		if farther <= shortFarther*(k+1) {
			return stops[k]
		}
	}
	return 0
}

// NoShort has the session go over short connections no more for shortRest: what is left
// for one is not worth it.
func (l *Limits) NoShort() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.noShort, l.fewer, l.lately, l.shortDid = time.Now().Add(shortRest), 0, nil, false
	if l.short {
		l.short = false
		l.log.Info("short connections are stopped as well, however little each carries: the network goes by something else, and the session goes over a connection as before", "for", shortRest.String())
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
	l.mu.Lock()
	defer l.mu.Unlock()
	l.anew++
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
