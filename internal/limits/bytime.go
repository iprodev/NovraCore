// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"slices"
	"time"
)

// Over HTTP/3 a network was seen to stop each connection after a time, whatever it had
// carried, and hardly to let it go on over another of the device's ports: one after a second
// and a half, the next after more than three. So the lives of those that were stopped are all
// that is gone by (ByTime): the next takes the place of the one there is within half of the
// shortest. That one lived for more than twice as long as another is no sign of chance there.
// And how many were made anew in time says little, there being one every second: it is by the
// time since the last was stopped that one goes on for longer again, to see whether it still
// is.
const (
	// TimeLeast is how soon a connection takes the place of another at the soonest: making
	// one takes some round trips.
	TimeLeast = 700 * time.Millisecond
	// After timeCalm with none stopped the next goes on for grows times as long; twice as
	// long after each time that one was, timeCalmMost at the most. Where timeSteps of those
	// were let go on, the next does for grows times as long again.
	timeCalm     = 5 * time.Minute
	timeCalmMost = time.Hour
	timeSteps    = 3
	// Where timeUseless of the last timeLately were stopped though each was to have another in
	// its place as soon as can be, that is no help: it is left for a while (shortRests).
	timeUseless = 3
	timeLately  = 5
)

// ByTime has l be of connections that the network stops by time alone. It is for before a
// way has l; it returns l.
func (l *Limits) ByTime() *Limits {
	l.byTime = true
	return l
}

// Timed reports whether l is by time alone.
func (l *Limits) Timed() bool { return l != nil && l.byTime }

// suspect is a connection that went silent while another answered: whether the network
// stopped it, and not the line, is not known yet.
type suspect struct {
	made time.Time
	stop Stop
}

// Suspect notes that a connection, made at made, went silent having lived for so long, with
// nothing having gone or come on it for idle before, and that another made beside it answers.
// Connections are made anew by that at once: whether the network stopped it is known seconds
// later (Stopped, Pardon), and by then the next one would be stopped too.
func (l *Limits) Suspect(made time.Time, idle, lived time.Duration) {
	if l == nil || !l.byTime || idle >= idleMost {
		return
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if slices.ContainsFunc(l.told, made.Equal) || slices.ContainsFunc(l.suspects, func(s suspect) bool { return s.made.Equal(made) }) {
		return
	}
	l.suspects = append(l.suspects[max(0, len(l.suspects)-stopsKept):], suspect{made, Stop{At: now, Carried: Carried{Lived: lived}}})
	l.byLivesLocked(now)
}

// Pardon notes that the connection made at made answers again: the line had stalled.
func (l *Limits) Pardon(made time.Time) {
	if l == nil || !l.byTime {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	n := len(l.suspects)
	if l.suspects = slices.DeleteFunc(l.suspects, func(s suspect) bool { return s.made.Equal(made) }); len(l.suspects) < n {
		l.byLivesLocked(time.Now())
	}
}

// stoppedByTime is Stopped where l is by time. Under l.mu.
func (l *Limits) stoppedByTime(made time.Time, s Carried, now time.Time) {
	l.suspects = slices.DeleteFunc(l.suspects, func(o suspect) bool { return o.made.Equal(made) })
	if len(l.stops) > 0 {
		l.again++
	}
	if l.trying {
		l.trying, l.tries = false, l.tries+1
	}
	soonest := !l.soonest.IsZero() && made.After(l.soonest)
	l.alone, l.grown = true, 0
	l.stops = slices.DeleteFunc(l.stops, func(s Stop) bool { return now.Sub(s.At) >= learnedFor })
	l.stops = append(l.stops, Stop{At: now, Carried: s})
	l.stops = l.stops[max(0, len(l.stops)-stopsKept):]
	l.known++
	if soonest {
		l.didLocked(false, now)
	}
	l.byLivesLocked(now)
	l.keepLocked()
}

// didLocked notes how one fared that was to be let go as soon as can be: well, that another
// took its place in time. Under l.mu.
func (l *Limits) didLocked(well bool, now time.Time) {
	l.lately = append(l.lately, shortOne{stopped: !well})
	l.lately = l.lately[max(0, len(l.lately)-timeLately):]
	if well {
		if l.rests > 0 && len(l.lately) == timeLately {
			l.rests = 0
			l.turns.did()
		}
		return
	}
	stopped := 0
	for _, o := range l.lately {
		if o.stopped {
			stopped++
		}
	}
	if stopped < timeUseless {
		return
	}
	rest := shortRests[min(l.rests, len(shortRests)-1)]
	l.rests++
	l.noShort, l.lately, l.at = now.Add(rest), nil, now
	l.log.Info("connections of the way are stopped however soon another takes their place: that is no help, and it goes over each as long as it carries", "for", rest.String())
	l.turns.failed(now)
}

// anewByTime is Anew where l is by time. Under l.mu.
func (l *Limits) anewByTime(now time.Time) {
	if !l.soonest.IsZero() {
		l.didLocked(true, now)
	}
	switch {
	case l.after == 0:
		return
	case l.trying:
		if l.grown++; l.grown < timeSteps {
			return
		}
	case now.Sub(l.lastStopLocked()) < min(timeCalm<<min(l.tries, 4), timeCalmMost):
		return
	}
	l.trying, l.grown = true, 0
	if after := grows * l.after; after < offAfter {
		l.timedLocked(after)
		return
	}
	l.trying, l.tries, l.known, l.stops, l.suspects = false, 0, 0, nil, nil
	l.timedLocked(0)
}

// timedLocked has connections made anew after so long. Under l.mu.
func (l *Limits) timedLocked(after time.Duration) {
	was := l.after
	if after == was {
		return
	}
	if l.after = after; after == 0 || after > TimeLeast {
		l.soonest = time.Time{}
	} else {
		l.soonest = time.Now()
	}
	switch {
	case after == 0:
		l.log.Info("connections are made anew by their age alone again")
	case was == 0:
		l.log.Info("the network stops a connection after a while: from now on another takes the place of each before", "after", after.Round(10*time.Millisecond).String())
	default:
		l.log.Debug("when connections are made anew has changed", "after", after.Round(10*time.Millisecond).String())
	}
	l.changedLocked()
}

// lastStopLocked is when one was last stopped. Under l.mu.
func (l *Limits) lastStopLocked() (last time.Time) {
	for _, s := range l.stops {
		last = later(last, s.At)
	}
	for _, s := range l.suspects {
		last = later(last, s.stop.At)
	}
	return last
}

// byLivesLocked has connections made anew by the shortest that one lived that was stopped
// lately, or that may have been. Under l.mu.
func (l *Limits) byLivesLocked(now time.Time) {
	var least time.Duration
	look := func(s Stop) {
		// One that hardly lived tells of a line that stood still as it was made, or that none
		// is made anew in time: to be let go sooner than can be would be no help.
		if s.Lived >= TimeLeast/2 && now.Sub(s.At) < heldFor && (least == 0 || s.Lived < least) {
			least = s.Lived
		}
	}
	for _, s := range l.stops {
		look(s)
	}
	for _, s := range l.suspects {
		look(s.stop)
	}
	if least == 0 || least/2 >= offAfter || now.Before(l.noShort) {
		l.timedLocked(0)
		return
	}
	l.timedLocked(max(least/2, TimeLeast))
}
