// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"log/slog"
	"math"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// Some networks let so many packets of a connection through, or carry it for
// so long, and then stop it without a word; and to them each of the server's
// ports, from each of the client's sockets, is a connection of its own. Some
// of them do so only with one they do not take for something they know by its
// first packets, a call above all: so once a port was stopped each begins as
// a call does (FirstSTUN), and that may be all it takes. Where such a one is
// stopped too, a way that can go on over another port (Hopper) does better to
// leave each before it is. How much one lets through is not known until one
// was stopped; from then on ports are left after a third of that.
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
	// after calmMovesOnce, but not where that was by time: there a port is left
	// every few seconds, and a stopped one is found out after as long as many
	// more of them take. And one is used for timeGrows times as long then, not
	// twice, which is just as long as it was: where it is time that stops them,
	// it stops that one, and it is known at once. Once more than offAfter would
	// be let through, nothing is counted any more.
	calmMoves     = 64
	calmMovesOnce = 8
	timeGrows     = 4
	offAfter      = 256
	// A connection that leaves more ports than this within a second sends fast.
	// They are left after half of what the fewest let through at once, which stops
	// none; and where it leaves as many still, the network lets so much through that
	// it counts nothing, and they are left after twice as much.
	movesASecond = 20
	// learnedFor is how long what was learned stands.
	learnedFor = 24 * time.Hour
	// Of a port that began as a call does, callsHelp times as many packets as
	// one that did not let through tell that this helped, and that it was
	// stopped after fewer, that it did not: none begins so any more. Where
	// another tells that it helped it takes callsFail of those, and so it does
	// where one was stopped after fewer than half as many, for that may have
	// been chance: ports begin so still, and are counted. So many, one after
	// another, not answered at all, where each time one that did not begin so
	// was, tell the same.
	callsHelp = 2
	callsFail = 2
	// The one that goes ahead (OneAhead) is left after a quarter more than what
	// the fewest let through, but no fewer than aheadLeast more: what goes over it
	// is lost from there on where the network stops it. No other goes ahead for
	// aheadNot after one that was.
	aheadLeast = 6
	aheadNot   = 10 * time.Minute
	// A port left before it was stopped, on whose next nothing ever came, counts
	// strayCosts, and one on whose next something did takes one of that off. At
	// strayMost none is left so for strayLasts: the far end does not follow, or
	// not from one to the next as often as that.
	strayCosts = 4
	strayMost  = 7
	strayLasts = time.Hour
	// And one on which nothing ever came, though something did on another meanwhile, deadCosts, and
	// one that was answered takes one of that off: from deadMost on many a port is dead there from
	// its beginning. It counts to deadEnough.
	deadCosts  = 4
	deadMost   = 7
	deadEnough = 24
)

// calls is what is known, on a network, of ports that begin as a call does.
type calls int32

const (
	// callsUnknown: nothing. What goes first on a port is the way's own.
	callsUnknown calls = iota
	// callsGo: a port that did not begin so was stopped, and each does now.
	callsGo
	// callsUseless: those that did were stopped as soon, or not answered. None
	// does, for that costs two packets of the few a port lets through.
	callsUseless
)

// Limits is what was learned, on one network and by one way, of how much a port lets
// through before the network stops it: after how much the way leaves one for the next. All
// the connections of the way have it together, as one that learned for itself would be
// stopped once more after each new one. Until a port of its own was stopped a way goes by
// what others of its kind know (Guess). A nil Limits has learned nothing, and learns
// nothing.
type Limits struct {
	after  atomic.Int32 // packets, both ways together; 0: none are counted
	within atomic.Int64 // and how long a port is used at the most; 0: not bounded by this
	calls  atomic.Int32 // what is known of ports that begin as a call does
	// plain is after how many packets one that did not begin so was stopped,
	// for which each does now.
	plain atomic.Int32

	// dead is as deadCosts has it, for as long as the program runs.
	dead atomic.Int32

	log  *slog.Logger
	keep func()
	many bool // ManyTell
	own  bool // OwnFirst
	one  bool // OneAhead

	mu     sync.Mutex
	mine   bool // something was learned by the way's own ports
	stops  []Stop
	known  int       // ports stopped, and counted by, since nothing was counted
	calm   int       // ports left since the last of them, or since after last grew
	judged time.Time // when calls was last learned
	proved bool      // a port that began as a call does told that it helps
	flows  []*flow
	// ahead: the next port goes ahead, which none does before notAhead. stray is
	// as strayCosts has it, and stays, until when a port is left only once it was
	// stopped.
	ahead    bool
	notAhead time.Time
	stray    int
	stays    time.Time
}

// Stop is a port the network stopped: when, after how many packets, both
// ways together, how long after its first, and whether it began as a call
// does.
type Stop struct {
	At      time.Time     `json:"at"`
	Packets int           `json:"packets"`
	Lived   time.Duration `json:"lived"`
	Call    bool          `json:"call,omitempty"`
}

// Learned is what Limits learned, to be kept between runs.
type Learned struct {
	After  int           `json:"after,omitempty"`
	Within time.Duration `json:"within,omitempty"`
	Stops  []Stop        `json:"stops,omitempty"`
	Known  int           `json:"known,omitempty"`
	// Calls is what is known of ports that begin as a call does, since
	// Judged; Plain, after how many packets one that did not was stopped; and
	// Proved, that one that did let more through.
	Calls  int       `json:"calls,omitempty"`
	Plain  int       `json:"plain,omitempty"`
	Judged time.Time `json:"judged,omitzero"`
	Proved bool      `json:"proved,omitempty"`
	// Stays is until when no port is left before it was stopped, as the far end
	// did not follow.
	Stays time.Time `json:"stays,omitzero"`
}

// Last is when any of it was learned last.
func (l Learned) Last() time.Time {
	var last time.Time
	if l.Calls != 0 {
		last = l.Judged
	}
	if n := len(l.Stops); n > 0 && l.Stops[n-1].At.After(last) {
		last = l.Stops[n-1].At
	}
	return last
}

// Stale reports whether so long has passed since a port was last stopped
// that what was learned says nothing of now.
func (l Learned) Stale(now time.Time) bool { return now.Sub(l.Last()) >= learnedFor }

// Most is that of all by which a port is let carry the most, those left out that are stale;
// zero where none is left.
func Most(all []Learned, now time.Time) (most Learned) {
	lets := func(l Learned) (packets int, lived time.Duration) {
		packets, lived = l.After, l.Within
		if packets == 0 {
			packets = math.MaxInt
		}
		if lived == 0 {
			lived = math.MaxInt64
		}
		return packets, lived
	}
	found := false
	for _, l := range all {
		if l.Stale(now) {
			continue
		}
		packets, lived := lets(l)
		if had, for_ := lets(most); !found || packets > had || packets == had && lived > for_ {
			found, most = true, l
		}
	}
	return most
}

// asked is l with what a release before calls were known of left, which
// counted from the first port stopped on: ports begin as calls do, to see
// whether that is not enough.
func (l Learned) asked() Learned {
	if l.Calls != 0 || l.After == 0 && l.Within == 0 || slices.ContainsFunc(l.Stops, func(s Stop) bool { return s.Call }) {
		return l
	}
	last := l.Stops[len(l.Stops)-1]
	return Learned{Stops: []Stop{last}, Calls: int(callsGo), Plain: last.Packets, Judged: last.At}
}

// NewLimits returns a Limits that has learned what was kept, if that is not
// stale. keep, if not nil, is called each time something was learned.
func NewLimits(kept Learned, log *slog.Logger, keep func()) *Limits {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	l := &Limits{log: log, keep: keep}
	if !kept.Stale(time.Now()) {
		kept = kept.asked()
		l.after.Store(int32(min(max(kept.After, 0), offAfter)))
		l.within.Store(int64(min(max(kept.Within, 0), withinMost)))
		l.stops, l.known, l.mine, l.stays = kept.Stops, kept.Known, true, kept.Stays
		l.callsOf(kept)
	}
	return l
}

func (l *Limits) callsOf(kept Learned) {
	if c := calls(kept.Calls); c == callsGo && kept.Plain > 0 || c == callsUseless {
		l.calls.Store(int32(c))
		l.plain.Store(int32(kept.Plain))
		l.judged, l.proved = kept.Judged, kept.Proved
	}
}

// Guess has l go by what was learned of another of its kind, until it learns by a port of its
// own. It returns l.
func (l *Limits) Guess(of Learned) *Limits {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.mine || of.Stale(time.Now()) {
		return l
	}
	of = of.asked()
	l.after.Store(int32(min(max(of.After, 0), offAfter)))
	l.within.Store(int64(min(max(of.Within, 0), withinMost)))
	l.known = of.Known
	if !l.own {
		l.callsOf(of)
	}
	return l
}

// ManyTell has a port that let stopMost packets through before it was stopped tell at once
// after how long the next are to be left. What stops one for how it began does so after its
// first packets: that the next begin as calls do would be no help, and cost one more stopped.
// It is for before a way has l; it returns l.
func (l *Limits) ManyTell() *Limits {
	l.many = true
	return l
}

// OwnFirst has l be of ports that begin with what was written for the network (FirstOwn).
// None begins as a call does, whatever is stopped: they are counted from the first that is.
// It is for before a way has l; it returns l.
func (l *Limits) OwnFirst() *Limits {
	l.own = true
	l.calls.Store(int32(callsUseless))
	return l
}

// OneAhead has it found out by one port alone, that goes ahead of the others, whether the
// network lets more through than what the ports are left after: only what goes over that one
// is lost, where they would all lose what is beyond it, each so soon left that none is found
// silent. And it has it noted whether the far end follows from one port to the next. It is
// for a way whose ports are said to be stopped only once that was asked, and before the way
// has l; it returns l.
func (l *Limits) OneAhead() *Limits {
	l.one = true
	return l
}

// Learned returns what l has learned by its own ports.
func (l *Limits) Learned() Learned {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.mine {
		return Learned{}
	}
	return Learned{After: int(l.after.Load()), Within: time.Duration(l.within.Load()), Stops: slices.Clone(l.stops), Known: l.known,
		Calls: int(l.calls.Load()), Plain: int(l.plain.Load()), Judged: l.judged, Proved: l.proved, Stays: l.stays}
}

// After is after how many packets a port is left; 0, not by that.
func (l *Limits) After() int {
	after, _ := l.now()
	return after
}

// Least is the least that a port let through that was stopped within learnedFor, and the
// least time one lived; 0 for none.
func (l *Limits) Least() (packets int, lived time.Duration) {
	if l == nil {
		return 0, 0
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, s := range l.stops {
		if now.Sub(s.At) >= learnedFor {
			continue
		}
		if i == 0 || packets == 0 {
			packets, lived = s.Packets, s.Lived
		}
		packets, lived = min(packets, s.Packets), min(lived, s.Lived)
	}
	return packets, lived
}

// calling is what is known of ports that begin as a call does.
func (l *Limits) calling() calls {
	if l == nil {
		return callsUnknown
	}
	return calls(l.calls.Load())
}

// first is what goes first on a port of a way that sends own first of itself.
func (l *Limits) first(own string) string {
	switch c := l.calling(); {
	case c == callsGo:
		return FirstSTUN
	case c == callsUseless && own == FirstSTUN:
		return ""
	}
	return own
}

// helps is how many packets a port that begins as a call does lets through,
// where one that did not was stopped, to tell that this helped; 0 where none
// was.
func (l *Limits) helps() int {
	if l.calling() != callsGo {
		return 0
	}
	return callsHelp * int(l.plain.Load())
}

// helped notes that a port that began as a call does let as much as helps
// through: those stopped before that were so by chance.
func (l *Limits) helped() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calling() == callsGo && !l.proved {
		l.proved, l.mine = true, true
		l.log.Info("beginning as a call does helps on this network: one of the server's ports let more through", "than", l.plain.Load())
		l.keepLocked()
	}
	l.pardonLocked()
}

// failed reports whether s began as a call does and was stopped as soon as
// one that did not. Under l.mu.
func (l *Limits) failed(s Stop) bool { return s.Call && s.Packets < callsHelp*int(l.plain.Load()) }

func (l *Limits) pardonLocked() {
	if l.calling() == callsGo {
		l.stops = slices.DeleteFunc(l.stops, l.failed)
	}
}

// unanswered notes that ports that begin as a call does are not answered, and
// others are.
func (l *Limits) unanswered(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.calling() != callsUseless {
		l.judgeLocked(callsUseless, now)
		if n := int(l.plain.Load()); n > 0 {
			l.countLocked(Stop{Packets: n}, now)
		}
	}
}

// judgeLocked has c be what is known of ports that begin as a call does. Under
// l.mu.
func (l *Limits) judgeLocked(c calls, now time.Time) {
	l.calls.Store(int32(c))
	l.judged, l.proved, l.mine = now, false, true
	switch c {
	case callsGo:
		l.log.Info("the network stopped one of the server's ports: from now on each begins as a call does, with STUN", "after packets", l.plain.Load())
	case callsUseless:
		l.log.Info("beginning as a call does is no help on this network: the server's ports begin so no more")
	}
	l.keepLocked()
}

func (l *Limits) keepLocked() {
	if l.keep != nil {
		go l.keep()
	}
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
	if fewest := l.fewestLocked(); l.ahead && fewest > 0 {
		// One at a time: how it fared is known only once nothing can come on it any more.
		l.ahead, l.notAhead = false, now.Add(aheadNot)
		f.ahead = fewest + max(fewest/4, aheadLeast)
	}
}

// fewestLocked is what the fewest packets were that a port let through that was stopped,
// however long ago; 0 where none tells. Under l.mu.
func (l *Limits) fewestLocked() (packets int) {
	for _, s := range l.stops {
		if s.Packets < stopMost && (packets == 0 || s.Packets < packets) {
			packets = s.Packets
		}
	}
	return packets
}

// aheadLeft judges f, the port that went ahead, which was left: final, once nothing can come
// on it any more.
func (l *Limits) aheadLeft(f *flow, final bool, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	after, within := l.now()
	fewest, passed := l.fewestLocked(), f.surely()
	switch {
	case f.ahead == 0 || after == 0 || f.slept(now):
		return
	case int(f.up.Load()+f.down.Load()) < f.ahead:
		// Left by time: it tells nothing.
		l.ahead = true
	case passed > (fewest+f.ahead)/2:
		// Those before were stopped for something else, or by chance.
		l.notAhead = now.Add(aheadNot)
		for i := range l.stops {
			if l.stops[i].Packets < passed {
				l.stops[i].Packets = stopMost
			}
		}
		if fewest = l.fewestLocked(); fewest > 0 {
			after = min(max(fewest/3, afterLeast), afterMost)
		} else {
			after = 0
		}
		l.setLocked(after, within)
	case !final:
		return
	default:
		l.known = max(l.known, 2)
		l.notAhead = now.Add(aheadNot)
		l.log.Debug("one of the ports went ahead, and was stopped as others were", "after packets", passed)
	}
	f.ahead = 0
}

// leftOneLocked notes that a port was left where one goes ahead of the others: they are left
// after no more than a third of what the fewest let through. What is under way to a port that
// was left still comes to it, and counts there: after half, a download beside a call took the
// rest of it, and every other word of the call was lost (16 packets a port, 80 ms to an answer:
// 41 to 45 % were answered, and 89 to 91 % after a third, of as large a download; of 40 and 120
// packets, as many words and a larger one). Under l.mu.
func (l *Limits) leftOneLocked(now time.Time, fast bool) {
	after, within := l.now()
	switch third := l.fewestLocked() / 3; {
	case after == 0:
		if l.calm >= calmMoves {
			l.growLocked(now, l.known > 1)
		}
	case after < third && (fast || l.calm >= calmMoves):
		l.calm = 0
		l.setLocked(min(2*after, third), within)
	case !l.ahead && !now.Before(l.notAhead) && (l.calm >= calmMoves || l.known == 1 && l.calm >= calmMovesOnce):
		l.calm, l.ahead = 0, true
	}
}

// fared notes of f, a port that was gone on to or tried, that it was answered, or that it was not as
// yet while another was. Under the mu of its Hopper.
func (l *Limits) fared(f *flow, answered bool) {
	costs := int32(deadCosts)
	switch {
	case l == nil || f.dead && !answered:
		return
	case f.dead:
		costs = -deadCosts // it was late
	case answered:
		costs = -1
	}
	f.dead = !answered
	for was := l.dead.Load(); !l.dead.CompareAndSwap(was, min(max(was+costs, 0), deadEnough)); was = l.dead.Load() {
	}
}

// deads reports whether many a port is dead from its beginning there.
func (l *Limits) deads() bool { return l != nil && l.dead.Load() >= deadMost }

// strayed notes that nothing ever came on a port gone on to before the one before it was
// stopped: the far end did not follow, or the network did not let it begin.
func (l *Limits) strayed(now time.Time) {
	if l == nil || !l.one {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.stray += strayCosts; l.stray < strayMost {
		return
	}
	l.stray, l.stays, l.mine = 0, now.Add(strayLasts), true
	l.after.Store(0)
	l.within.Store(0)
	l.known = 0
	l.log.Info("the far end does not go on with what comes from another port: for a while each is left only once nothing comes on it any more")
	l.keepLocked()
}

// followed notes that something came on a port that was gone on to so.
func (l *Limits) followed() {
	if l == nil || !l.one {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stray = max(l.stray-1, 0)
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
	case l.one:
		l.leftOneLocked(now, fast)
	case fast && l.after.Load() > 0:
		fewest, _ := l.leastLocked(now)
		l.growLocked(now, int(l.after.Load()) < fewest/2)
	case l.known == 1 && l.calm >= calmMovesOnce && l.after.Load() > 0:
		l.growLocked(now, false)
	case l.calm >= calmMoves:
		l.growLocked(now, l.known > 1 || l.after.Load() > 0)
	}
}

// growLocked has ports left after twice as much; held, for stopsFor after the
// last was stopped not after more than half of what the fewest let through.
// Under l.mu.
func (l *Limits) growLocked(now time.Time, held bool) {
	l.calm, l.mine = 0, true
	fewest, shortest := l.leastLocked(now)
	was, within := l.now()
	after := 2 * was
	if held && fewest > 0 {
		after = max(min(after, fewest/2), was)
	}
	if after > offAfter {
		after = 0
	}
	switch {
	case held && shortest > 0:
		within = max(min(2*within, shortest/2), withinLeast)
	case was == 0:
		within *= timeGrows
	default:
		within *= 2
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
		l.pardonLocked()
		l.log.Info("the network stops the server's ports no more: they are left by time alone again")
	case was == 0 && wasWithin == 0:
		l.log.Info("the network stops each of the server's ports after a while: from now on each is left before", "after packets", after, "after", within.String())
	default:
		l.log.Debug("when the server's ports are left has changed", "after packets", after, "after", within.String())
	}
	l.keepLocked()
}

// leastLocked is what the fewest packets were that a port stopped within
// stopsFor let through, and the shortest one lived; 0 where none tells: where
// ports begin as calls do, one that did not says nothing of them. Under l.mu.
func (l *Limits) leastLocked(now time.Time) (packets int, lived time.Duration) {
	for _, s := range l.stops {
		if now.Sub(s.At) >= stopsFor || !s.Call && l.calling() == callsGo {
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
		if o != f && o.call == f.call && now.Sub(o.last()) < passedFor && o.passed() >= 3*packets {
			return false
		}
	}
	if !l.mine {
		// By its own from now on: what others let through says nothing of it.
		l.mine = true
		l.after.Store(0)
		l.within.Store(0)
		l.stops, l.known = nil, 0
	}
	if !f.call && l.calling() == callsUseless && !l.own && now.Sub(l.judged) >= learnedFor {
		// They are tried once more, and nothing counted meanwhile.
		l.calls.Store(int32(callsUnknown))
		l.after.Store(0)
		l.within.Store(0)
		l.stops, l.known = nil, 0
	}
	stop := Stop{At: now, Packets: packets, Lived: lived, Call: f.call}
	l.stops = slices.DeleteFunc(l.stops, func(s Stop) bool { return now.Sub(s.At) >= stopsFor })
	l.stops = append(l.stops, stop)
	if !f.call && l.calling() == callsUnknown && !(l.many && packets >= stopMost && lived >= livedLeast) {
		l.plain.Store(int32(packets))
		l.judgeLocked(callsGo, now)
	}
	if l.calling() == callsGo {
		fails, surely := 0, false
		for _, s := range l.stops {
			if l.failed(s) {
				fails++
				surely = surely || !l.proved && s.Packets >= int(l.plain.Load())/2
			}
		}
		switch {
		case surely || fails >= callsFail:
			l.judgeLocked(callsUseless, now)
			l.known++ // the one that did not begin so told the same
		case !f.call:
			return true // what it says is of those that do not begin so
		}
	}
	l.countLocked(stop, now)
	return true
}

// countLocked has ports left before they let through what s did, or the least
// of those before it. Under l.mu.
func (l *Limits) countLocked(s Stop, now time.Time) {
	l.known++
	l.calm = 0
	if l.known > 1 {
		l.notAhead = now.Add(aheadNot)
	}
	fewest, shortest := l.leastLocked(now)
	after, within := l.now()
	if s.Packets < stopMost {
		if fewest == 0 {
			fewest = s.Packets
		}
		after = min(max(fewest/3, afterLeast), afterMost)
	}
	if s.Lived >= livedLeast {
		if within = max(shortest/2, withinLeast); within >= withinMost {
			within = 0
		}
	}
	if now.Before(l.stays) {
		after, within = 0, 0
	}
	if after == 0 && within == 0 {
		// Nothing to count by.
		l.known = 0
	}
	l.setLocked(after, within)
}
