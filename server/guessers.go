// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"container/list"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// An SSH way stands where the whole internet's programs that guess passwords come by. They never
// get in, and cost next to nothing; but they fill the log. So an address that guessed wrong a few
// times is turned away for a while as it connects, before anything is said to it. It is told
// nothing: OpenSSH says "Not allowed at this time" there only from 9.8 on, and the banner is an
// older one's.
//
// A client's own address is never turned away (clientPlaces): behind one of an operator's there
// are thousands of phones, a client's and one with such a program on it alike. Nor is one that is
// not the internet's: a relay or a tunnel may stand before the way.

const (
	// blockAfter is after how many wrong guesses within guessedWithin the way is closed to an
	// address, and blockFor for how long, where its settings do not say (Inbound.BlockAfter).
	// They come from a server's log of five hours: 99 addresses, most of them four times at once
	// every half a minute, 35 times in all, had 82 % of their connections turned away so; as
	// Fail2ban does it, 61 %, and as OpenSSH does (PerSourcePenalties), none.
	blockAfter = 3
	blockFor   = time.Hour

	guessedWithin = time.Hour

	mostBlockAfter = 100
	mostBlockFor   = 30 * 24 * time.Hour

	// mostPlaces is how many addresses are kept at most, of those who guess and of clients each:
	// the one there was nothing from the longest goes for a new one.
	mostPlaces = 1 << 16

	// clientFor is how long an address a client was connected from is a client's.
	clientFor = 24 * time.Hour

	// refusedWithin is how long a connection that was turned away is counted, a minute at a time.
	refusedWithin  = 24 * time.Hour
	refusedMinutes = int64(refusedWithin / time.Minute)
)

// placeOf is the address a connection is known by here: an IPv4 address, or the /64 of an IPv6
// one, all of which a single line has; the zero for one that is not known.
func placeOf(a netip.Addr) netip.Prefix {
	if !a.IsValid() {
		return netip.Prefix{}
	}
	a = seenAs(a.Unmap().WithZone(""))
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	p, _ := a.Prefix(64)
	return p
}

// seenAs is another address for tests, whose connections come from the loopback.
var seenAs = func(a netip.Addr) netip.Addr { return a }

// placeName is how the log writes a place: an address alone where it is one.
func placeName(p netip.Prefix) string {
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// clientPlaces are the addresses that clients were connected from in the last day, by any way.
type clientPlaces struct {
	now func() time.Time

	mu sync.Mutex
	by map[netip.Prefix]*clientPlace
	// left are those no client is connected from now, the one left longest ago first.
	left list.List
}

type clientPlace struct {
	at   netip.Prefix
	open int
	seen time.Time     // when the last way from there went
	left *list.Element // in clientPlaces.left, while none is open
}

// came notes that a client is connected from an address, as ways have it (session.Way.From),
// until what it returns is called.
func (c *clientPlaces) came(from string) (gone func()) {
	ap, err := netip.ParseAddrPort(from)
	if err != nil {
		return func() {}
	}
	at := placeOf(ap.Addr())
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.by == nil {
		c.by = map[netip.Prefix]*clientPlace{}
	}
	p := c.by[at]
	if p == nil {
		p = &clientPlace{at: at}
		c.by[at] = p
	}
	if p.open++; p.left != nil {
		c.left.Remove(p.left)
		p.left = nil
	}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if p.open--; p.open > 0 {
			return
		}
		p.seen = c.now()
		p.left = c.left.PushBack(p)
		c.tidy()
	}
}

// tidy forgets the addresses left more than a day ago, and those too many. Under mu.
func (c *clientPlaces) tidy() {
	old := c.now().Add(-clientFor)
	for e := c.left.Front(); e != nil; e = c.left.Front() {
		p := e.Value.(*clientPlace)
		if p.seen.After(old) && c.left.Len() <= mostPlaces {
			return
		}
		c.left.Remove(e)
		delete(c.by, p.at)
	}
}

// has reports whether a client is connected from there, or was in the last day.
func (c *clientPlaces) has(at netip.Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.by[at]
	return p != nil && (p.open > 0 || c.now().Sub(p.seen) < clientFor)
}

// guessers are those who guess the password of an SSH way: which addresses are turned away, until
// when, and how many connections were. It is in memory alone, begins anew with the server, and
// stays as the way is changed.
type guessers struct {
	now     func() time.Time
	clients *clientPlaces
	own     func(netip.Prefix) bool // whether an address is this machine's
	log     *slog.Logger

	mu    sync.Mutex
	after int // never, if negative
	long  time.Duration
	by    map[netip.Prefix]*guesser
	order list.List // of *guesser, the one there was nothing from the longest first
	since time.Time
	// refused are the connections turned away, by the minute of the last day they came in.
	refused [refusedMinutes]struct {
		minute int64
		n      int
	}
	hour guessedHour
}

// guesser is one address that guessed wrong.
type guesser struct {
	at    netip.Prefix
	wrong []time.Time // its wrong guesses within guessedWithin, while the way is open to it
	until time.Time   // until when the way is closed to it
	place *list.Element
}

// guessedHour is what one line of the log says of an hour.
type guessedHour struct {
	from           time.Time
	wrong, refused int
	places         map[netip.Prefix]struct{}
}

func newGuessers(now func() time.Time, clients *clientPlaces, own func(netip.Prefix) bool, log *slog.Logger) *guessers {
	return &guessers{now: now, clients: clients, own: own, log: log, after: blockAfter, long: blockFor,
		by: map[netip.Prefix]*guesser{}, since: now(), hour: guessedHour{from: now(), places: map[netip.Prefix]struct{}{}}}
}

// follow takes the way's settings as they are now.
func (g *guessers) follow(in Inbound) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.after, g.long = in.blockAfter(), in.blockFor()
}

// spares reports whether the way is never closed to an address: one that is not known, not the
// internet's or this machine's own, and one a client was connected from in the last day.
func (g *guessers) spares(at netip.Prefix) bool {
	return !at.IsValid() || !isPublic(at.Addr()) || g.own(at) || g.clients.has(at)
}

// turnsAway reports whether a connection from an address is to be closed as it comes.
func (g *guessers) turnsAway(from net.Addr) bool {
	at, now := g.placeOf(from), g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	w := g.by[at]
	// A client may have connected from there since, by another way.
	if g.after < 0 || w == nil || !now.Before(w.until) || g.clients.has(at) {
		return false
	}
	g.order.MoveToBack(w.place)
	minute := now.Unix() / 60
	m := &g.refused[minute%refusedMinutes]
	if m.minute != minute {
		m.minute, m.n = minute, 0
	}
	m.n++
	g.hour.refused++
	return true
}

func (g *guessers) placeOf(from net.Addr) netip.Prefix {
	ap, _ := addrPortOf(from)
	return placeOf(ap.Addr())
}

// guessed notes a wrong name, password or key from an address, and closes the way to it if that
// was one too many.
func (g *guessers) guessed(from net.Addr) {
	at := g.placeOf(from)
	spared := g.spares(at)
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.hour.wrong++
	if len(g.hour.places) < mostPlaces {
		g.hour.places[at] = struct{}{}
	}
	if spared || g.after < 0 {
		return
	}
	w := g.by[at]
	switch {
	case w == nil:
		if g.order.Len() >= mostPlaces {
			g.drop(g.order.Front())
		}
		w = &guesser{at: at}
		w.place = g.order.PushBack(w)
		g.by[at] = w
	case now.Before(w.until):
		return // on a connection from before
	default:
		g.order.MoveToBack(w.place)
	}
	old := now.Add(-guessedWithin)
	for len(w.wrong) > 0 && !w.wrong[0].After(old) {
		w.wrong = w.wrong[1:]
	}
	if w.wrong = append(w.wrong, now); len(w.wrong) < g.after {
		return
	}
	wrong := len(w.wrong)
	w.wrong, w.until = nil, now.Add(g.long)
	g.log.Debug("closed to an address that guesses", "from", placeName(at), "wrong", wrong, "until", w.until.UTC().Format(time.RFC3339))
}

// drop forgets an address. Under mu.
func (g *guessers) drop(e *list.Element) {
	g.order.Remove(e)
	delete(g.by, e.Value.(*guesser).at)
}

// tidy, called every minute, forgets the addresses there is nothing to know of any more, and
// writes what an hour had, if it had something.
func (g *guessers) tidy() {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	old := now.Add(-guessedWithin)
	for e := g.order.Front(); e != nil; e = g.order.Front() {
		w := e.Value.(*guesser)
		if now.Before(w.until) || len(w.wrong) > 0 && w.wrong[len(w.wrong)-1].After(old) {
			break
		}
		g.drop(e)
	}
	if now.Sub(g.hour.from) < time.Hour {
		return
	}
	if g.hour.wrong > 0 || g.hour.refused > 0 {
		g.log.Debug("guesses in the last hour", "wrong", g.hour.wrong, "addresses", len(g.hour.places), "turned away", g.hour.refused)
	}
	g.hour = guessedHour{from: now, places: map[netip.Prefix]struct{}{}}
}

// followGuessers has each SSH way of f know of those who guess its password: as its settings say
// now, and what it knew, for as long as it is on the same port.
func (s *Server) followGuessers(f *File) {
	s.guessMu.Lock()
	defer s.guessMu.Unlock()
	was := s.guess
	s.guess = map[string]*guessers{}
	for _, in := range f.Inbounds {
		if in.Type != InboundSSH {
			continue
		}
		g := was[in.listen()]
		if g == nil {
			g = newGuessers(s.now, &s.book.clients, s.isOwn, s.log.With("component", "ssh"))
		}
		g.follow(in)
		s.guess[in.listen()] = g
	}
}

// guessersOf are those of an SSH way; nil while the server does not run.
func (s *Server) guessersOf(in Inbound) *guessers {
	s.guessMu.Lock()
	defer s.guessMu.Unlock()
	return s.guess[in.listen()]
}

// tidyGuessers is called every minute.
func (s *Server) tidyGuessers() {
	s.guessMu.Lock()
	defer s.guessMu.Unlock()
	for _, g := range s.guess {
		g.tidy()
	}
}

// isOwn reports whether an address of this machine is there: one of its interfaces', or the one
// it is reached at from outside.
func (s *Server) isOwn(at netip.Prefix) bool {
	host := s.File().Host()
	if a, err := netip.ParseAddr(host); err == nil && at.Contains(a.Unmap()) {
		return true
	}
	if a := s.machine.address(host); a.IsValid() && at.Contains(a) {
		return true
	}
	addrs, _ := net.InterfaceAddrs()
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		n, ok := a.(*net.IPNet)
		if !ok {
			return false
		}
		x, ok := netip.AddrFromSlice(n.IP)
		return ok && at.Contains(x.Unmap())
	})
}

// WayBlocking is how an SSH way stands with those who guess its password: numbers, and no address.
type WayBlocking struct {
	// On is whether the way is closed to an address at all: After so many wrong names, passwords
	// or keys within an hour, for so many seconds (For).
	On    bool `json:"on"`
	After int  `json:"after,omitempty"`
	For   int  `json:"for,omitempty"`
	// Refused is how many connections were turned away as they came, and Since from when they are
	// counted: 24 hours ago, or since the server started if that is later. Blocked is to how many
	// addresses the way is closed now.
	Refused int       `json:"refused"`
	Blocked int       `json:"blocked"`
	Since   time.Time `json:"since,omitzero"`
}

// blockAfter is after how many wrong guesses an SSH way is closed to an address; never if
// negative.
func (in Inbound) blockAfter() int {
	if in.BlockAfter == 0 {
		return blockAfter
	}
	return in.BlockAfter
}

// blockFor is for how long.
func (in Inbound) blockFor() time.Duration {
	if in.BlockFor == 0 {
		return blockFor
	}
	return time.Duration(in.BlockFor) * time.Second
}

// blocking is what an SSH way's settings say.
func (in Inbound) blocking() WayBlocking {
	v := WayBlocking{On: in.blockAfter() >= 0}
	if v.On {
		v.After, v.For = in.blockAfter(), int(in.blockFor()/time.Second)
	}
	return v
}

// view is how it stands now, for the way as it is in the file.
func (g *guessers) view(in Inbound) WayBlocking {
	v, now := in.blocking(), g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	v.Since = now.Add(-refusedWithin)
	if g.since.After(v.Since) {
		v.Since = g.since
	}
	v.Since = v.Since.UTC().Truncate(time.Second)
	for minute, i := now.Unix()/60, int64(0); i < refusedMinutes; i++ {
		if m := g.refused[(minute-i)%refusedMinutes]; m.minute == minute-i {
			v.Refused += m.n
		}
	}
	if g.after >= 0 {
		for at, w := range g.by {
			if now.Before(w.until) && !g.clients.has(at) {
				v.Blocked++
			}
		}
	}
	return v
}
