// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"log/slog"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/short"
)

// A server may let a device have only so many connections at once over one of its ways
// (ServerConfig.DeviceConns): all of the device's count together, those of each of its
// sessions, and each of the short ones a way is made of; of XHTTP's, one for all the
// requests that carry one.
//
// A connection the network stopped is one too, until the server finds it dead, and that
// takes it over a minute: a phone would stand before the door meanwhile. So where a way has
// such a bound,
//   - one that owes an answer, and on which nothing came for seatDead, is closed once
//     another of the device's answers. The last one is not: the phone may be asleep.
//   - where there is no room for a new one, the one that owes an answer for longest, for more
//     than seatOwes, gives its place to it at once; and where none does, all are asked for a
//     word. The new one is turned away only once every one answered.
const (
	seatDead  = 5 * time.Second
	seatOwes  = time.Second
	seatAsked = 3 * time.Second // the longest that the answers are waited for
	// seatLook is how often the connections are looked over.
	seatLook = 500 * time.Millisecond
	// seatSays is how often it is said how many were turned away.
	seatSays = time.Minute
)

// deviceKey is one device of a user's: by the name it gives, else by where it comes from.
type deviceKey struct {
	user [noise.KeySize]byte
	name string
}

// deviceOf is the device of a connection of user's, whose client gave name and comes from
// the address from.
func deviceOf(user []byte, name, from string) (d deviceKey) {
	copy(d.user[:], user)
	if d.name = name; name == "" {
		if d.name = from; from != "" {
			if host, _, err := net.SplitHostPort(from); err == nil {
				d.name = host
			}
		}
	}
	return d
}

// seated is what a connection carries, as far as its place goes.
type seated interface {
	// Owes is since when an answer is due on it and nothing came, zero where none is; when
	// something last came; and whether nothing more is to go or come on it.
	Owes() (since, heard time.Time, spare bool)
	// End ends it: what is under way on it goes again on another.
	End()
}

// asked is a seated that can be asked for a word: Ask does, and says how long the answer
// may take.
type asked interface {
	Ask() (within time.Duration)
}

// seat is the place of one of a device's connections.
type seat struct {
	of   *seats
	dev  deviceKey
	way  string
	most func() int
	what seated // nil until it is known; under of.mu
	gone bool
}

// seats are the places of all the devices' connections.
type seats struct {
	mu      sync.Mutex
	by      map[deviceKey][]*seat
	looking bool
	// turned is how many were turned away on each way since it was last said.
	turned map[string]int
}

// take has a place for one more connection of dev's over way, where there are to be no more
// than most says, 0 for any number: one that is dead gives its own. ok is false where there
// is none.
func (ss *seats) take(ctx context.Context, dev deviceKey, way string, most func() int, log *slog.Logger) (*seat, bool) {
	s := &seat{of: ss, dev: dev, way: way, most: most}
	var asked, until time.Time
	for {
		ss.mu.Lock()
		n := most()
		if n <= 0 || ss.countLocked(dev, way) < n {
			ss.addLocked(s)
			ss.mu.Unlock()
			return s, true
		}
		now := time.Now()
		if one := ss.givesLocked(dev, way, now); one != nil {
			ss.dropLocked(one)
			ss.addLocked(s)
			ss.mu.Unlock()
			one.what.End()
			return s, true
		}
		if asked.IsZero() {
			asked = now
			until = now.Add(seatOwes + 2*seatLook/5)
			for _, within := range ss.askLocked(dev, way) {
				until = later(until, now.Add(min(within, seatAsked)))
			}
		}
		if !now.Before(until) {
			ss.turnLocked(way, log)
			ss.mu.Unlock()
			return nil, false
		}
		ss.mu.Unlock()
		select {
		case <-time.After(50 * time.Millisecond):
		case <-ctx.Done():
			return nil, false
		}
	}
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (ss *seats) countLocked(dev deviceKey, way string) (n int) {
	for _, s := range ss.by[dev] {
		if s.way == way {
			n++
		}
	}
	return n
}

func (ss *seats) addLocked(s *seat) {
	if ss.by == nil {
		ss.by = map[deviceKey][]*seat{}
	}
	ss.by[s.dev] = append(ss.by[s.dev], s)
	if !ss.looking && s.most() > 0 {
		ss.looking = true
		time.AfterFunc(seatLook, ss.look)
	}
}

func (ss *seats) dropLocked(s *seat) {
	if s.gone {
		return
	}
	s.gone = true
	list := slices.DeleteFunc(ss.by[s.dev], func(o *seat) bool { return o == s })
	if len(list) == 0 {
		delete(ss.by, s.dev)
	} else {
		ss.by[s.dev] = list
	}
}

// givesLocked is the one of dev's connections over way that gives its place to another: one
// that nothing more is to go or come on; else the one that owes an answer for longest, for
// more than seatOwes; nil, none.
func (ss *seats) givesLocked(dev deviceKey, way string, now time.Time) (gives *seat) {
	var longest time.Duration
	for _, s := range ss.by[dev] {
		if s.way != way || s.what == nil {
			continue
		}
		since, _, spare := s.what.Owes()
		if spare {
			return s
		}
		if !since.IsZero() && now.Sub(since) > max(seatOwes, longest) {
			longest, gives = now.Sub(since), s
		}
	}
	return gives
}

// askLocked asks each of dev's connections over way for a word, and returns how long each
// answer may take.
func (ss *seats) askLocked(dev deviceKey, way string) (within []time.Duration) {
	for _, s := range ss.by[dev] {
		if a, ok := s.what.(asked); ok && s.way == way {
			within = append(within, a.Ask())
		}
	}
	return within
}

// look closes the connections that are dead while another of the device's answers, and
// goes on for as long as any way has a bound.
func (ss *seats) look() {
	now := time.Now()
	var dead []*seat
	ss.mu.Lock()
	bound := false
	for _, list := range ss.by {
		if len(list) < 2 {
			bound = bound || list[0].most() > 0
			continue
		}
		type state struct{ since, heard time.Time }
		states := make([]state, len(list))
		for i, s := range list {
			if s.what != nil {
				states[i].since, states[i].heard, _ = s.what.Owes()
			}
		}
		for i, s := range list {
			if s.what == nil || s.most() <= 0 {
				continue
			}
			bound = true
			since := states[i].since
			if since.IsZero() || now.Sub(since) < seatDead {
				continue
			}
			for j := range list {
				// Another was heard since this one's answer was due, and owes none for long.
				if j != i && states[j].heard.After(since) && (states[j].since.IsZero() || now.Sub(states[j].since) < seatOwes) {
					dead = append(dead, s)
					break
				}
			}
		}
	}
	for _, s := range dead {
		ss.dropLocked(s)
	}
	if ss.looking = bound; bound {
		time.AfterFunc(seatLook, ss.look)
	}
	ss.mu.Unlock()
	for _, s := range dead {
		s.what.End()
	}
}

// turnLocked counts a connection turned away on way, and has the log say how many were,
// seatSays later.
func (ss *seats) turnLocked(way string, log *slog.Logger) {
	if ss.turned == nil {
		ss.turned = map[string]int{}
	}
	if ss.turned[way]++; ss.turned[way] > 1 {
		return
	}
	time.AfterFunc(seatSays, func() {
		ss.mu.Lock()
		n := ss.turned[way]
		delete(ss.turned, way)
		ss.mu.Unlock()
		log.Info("connections were turned away: their devices have as many over the way as it lets them, and each answers", "way", way, "connections", n, "within", seatSays.String())
	})
}

// carries says what the connection carries.
func (s *seat) carries(what seated) {
	if s == nil {
		return
	}
	s.of.mu.Lock()
	defer s.of.mu.Unlock()
	s.what = what
}

// leave gives the place back.
func (s *seat) leave() {
	if s == nil {
		return
	}
	s.of.mu.Lock()
	defer s.of.mu.Unlock()
	s.of.dropLocked(s)
}

// waySeated is a connection that carries a session as a way of it.
type waySeated struct {
	d *durable
	w *way
}

func (c waySeated) Owes() (since, heard time.Time, spare bool) { return c.d.owes(c.w) }
func (c waySeated) End()                                       { c.d.lose(c.w, errSilent) }
func (c waySeated) Ask() time.Duration                         { return c.d.ask(c.w) }

var _ seated = (*short.Conn)(nil)
