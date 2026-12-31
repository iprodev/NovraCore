// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/version"
	"github.com/iprodev/novracore/internal/wire"
)

// What was tried is told to the server it was tried towards (relay.Report),
// through the first connection to it on the same network: at once after
// connecting, and what is tried while connected, a way made ready beside
// the one in use or checked now and then, a while later. A try the server
// could not be told of yet is kept until it can be: one the user called
// off, or that failed with all the others, is the one it most needs to
// hear of, and there is no connection to tell it through then. Kept between
// runs too, as an application is closed soon after a connection was given
// up.
var (
	// givenUpAfter is how long a way has been tried when the user calls
	// connecting off for it to count as one that did not connect.
	givenUpAfter = 3 * time.Second
	// tellEvery is how long after one report the next is sent, but for
	// one of a connection just made.
	tellEvery = 5 * time.Minute
)

const (
	// untoldKept is how long a try is kept to be told, and untoldUnnamed,
	// how long one on a network that has no name, which the next such
	// network may not be.
	untoldKept    = 12 * time.Hour
	untoldUnnamed = time.Hour
	// untoldMost is how many are kept, the newest.
	untoldMost = 96
	// triesTold is how many one report has, the newest.
	triesTold = 32
	// untoldName is what they are kept under between runs.
	untoldName = "tries"
)

// errGivenUp is how a try ended that the user called off having waited.
var errGivenUp = errors.New("the user did not wait for it")

// attempt is one chain tried: how long it took, how it ended, the steps
// it got through (phase), and how its way fared once made (prove.go).
type attempt struct {
	took   time.Duration
	rtt    time.Duration // how soon it answers, where that was measured (measureWay)
	err    error
	phases map[string]int
	proof  proof
	shown  string // the name its decoy showed (transport.Shows), where known
	// names are those shown before that, on connections that came to nothing. Of a way that
	// begins with what was written for the network they and shown are what that is called,
	// and texts is what was written there (textsOn).
	names []relay.NameTry
	texts string
	// short is transport.WayNews.Short.
	short *transport.ShortWay
	// trouble is how long after the session's trouble began a way over DNS made for that was
	// up, or came to nothing (besideDNS); 0 for any other.
	trouble time.Duration
}

// KeptMemory keeps what the engine gives it between runs, by a name of the
// engine's.
type KeptMemory interface {
	Keep(name string, raw json.RawMessage) error
	Kept(name string) json.RawMessage
}

// untold are the tries no server was told of yet.
type untold struct {
	mu     sync.Mutex
	list   []untoldTry
	loaded bool
	// made are the ways that connected and whose fate is not known yet;
	// told, the last way of each chain whose fate was told: when it was
	// made, and whether as choked.
	made map[string]madeWay
	told map[string]wayTold
	// names are those shown on a way's connections that came to nothing, by the
	// network and the way, till the way's next try is told of.
	names map[string][]relay.NameTry
}

// nameFared notes how a name fared that was shown on a connection of c on network
// that came to nothing.
func (u *untold) nameFared(network string, c config.Chain, n relay.NameTry) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.nameFaredLocked(network+"\x00"+c.Digest(), n)
}

func (u *untold) nameFaredLocked(key string, n relay.NameTry) {
	if u.names == nil || len(u.names) >= 256 {
		u.names = map[string][]relay.NameTry{}
	}
	names := append(u.names[key], n)
	u.names[key] = names[max(0, len(names)-relay.MostNames):]
}

// firstFared is nameFared of what was written to go ahead of c: a way to a CDN tries it
// towards several addresses at once, and is told of once, as it fared best.
func (u *untold) firstFared(network string, c config.Chain, n relay.NameTry) {
	u.mu.Lock()
	defer u.mu.Unlock()
	key := network + "\x00" + c.Digest()
	i := slices.IndexFunc(u.names[key], func(had relay.NameTry) bool { return had.Name == n.Name })
	switch {
	case i < 0:
		u.nameFaredLocked(key, n)
	case n.Fate != relay.NameSilent:
		u.names[key][i].Fate = n.Fate
	}
}

// takeNames is before, and those noted of c on network since.
func (u *untold) takeNames(network string, c config.Chain, before []relay.NameTry) []relay.NameTry {
	u.mu.Lock()
	defer u.mu.Unlock()
	key := network + "\x00" + c.Digest()
	since := u.names[key]
	delete(u.names, key)
	return append(slices.Clone(before), since...)
}

type wayTold struct {
	made   time.Time
	choked bool
}

type untoldTry struct {
	Peer    string    `json:"peer"`
	Network string    `json:"network,omitempty"`
	Try     relay.Try `json:"try"`
	At      time.Time `json:"at"`
}

func (u untoldTry) stale(now time.Time) bool {
	if u.Network == "" {
		return now.Sub(u.At) > untoldUnnamed
	}
	return now.Sub(u.At) > untoldKept
}

// tryOf is what a server is told of a try of chain c; ok false where c is
// not one of a Novra server's.
func tryOf(c config.Chain, a attempt) (try relay.Try, ok bool) {
	way, form, port, ok := wayOf(c)
	if !ok || c.Peer() == "" || errors.Is(a.err, transport.ErrBadOptions) {
		// One this build cannot make, its server being newer, was not tried.
		return relay.Try{}, false
	}
	if _, went := a.phases[phase.Decoy]; form == config.FormDecoy && !went && a.shown == "" && len(a.names) == 0 {
		form = config.FormWhole // none could go: the hello went as it is
	}
	try = relay.Try{Way: way, Form: form, Port: port, Phases: maps.Clone(a.phases), Names: namesOf(a), Texts: a.texts, TroubleMS: int(a.trouble.Milliseconds())}
	delete(try.Phases, phase.Decoy)
	switch {
	case a.err == nil:
		try.OK, try.MS, try.Fate = true, int(a.took.Milliseconds()), string(a.proof.health)
	case errors.Is(a.err, errChoked):
		try.OK, try.MS, try.Fate = true, int(a.took.Milliseconds()), relay.FateChoked
	default:
		try.Why = why(a.err)
		return try, true
	}
	if s := a.short; s != nil {
		try.Short = &relay.Short{Conns: s.Made, Late: s.Late, Stopped: s.Stopped, Share: s.Share, Packets: s.Packets, Setup: s.Setup, Tickets: s.Tickets, Begun: s.Begun}
	}
	try.LivedMS = int(a.proof.lived.Milliseconds())
	if c := a.proof.count; c != (wire.Count{}) {
		try.Packets = []int{c.PacketsUp, c.PacketsDown}
		try.KB = []int{int((c.BytesUp + 512) >> 10), int((c.BytesDown + 512) >> 10)}
		if p := c.Ports; p != nil {
			try.Moves, try.Stops, try.StopsAt = p.Moves, p.Stops, p.After
			switch {
			case p.Calls > 0:
				try.STUN = relay.STUNHelped
			case p.Calls < 0:
				try.STUN = relay.STUNNoHelp
			}
		}
	}
	return try, true
}

// namesOf are the names a try showed, in the order it did, with how each fared.
func namesOf(a attempt) []relay.NameTry {
	names := slices.Clone(a.names)
	if a.shown != "" {
		last := relay.NameTry{Name: a.shown}
		switch {
		case errors.Is(a.err, errChoked):
			last.Fate = relay.NameStopped
		case a.err == nil && a.proof.health == healthy:
			last.Fate = relay.NameThrough
		case a.texts != "":
			last.Fate = relay.NameAnswered
		}
		// It may have been silent towards another address before.
		names = append(slices.DeleteFunc(names, func(n relay.NameTry) bool { return a.texts != "" && n.Name == a.shown }), last)
	}
	return names[max(0, len(names)-relay.MostNames):]
}

// madeWay is a way that connected, and of which its server is told once it
// is known what became of it (fateOf), so that one connection is one try.
type madeWay struct {
	network string
	chain   config.Chain
	a       attempt
	at      time.Time
}

// madeWay notes that chain c connected on network as a says.
func (e *Engine) madeWay(s *session, network string, c config.Chain, a attempt) {
	a.names, a.texts = e.untold.takeNames(network, c, a.names), e.textsOn(network, c)
	if s.settings.NoReport || c.OverDNS() {
		// Of a way over DNS nothing more is told (transport.Env.Ways).
		e.keepTry(s, network, c, a)
		s.tellSoon(false)
		return
	}
	u := &e.untold
	u.mu.Lock()
	before, had := u.made[c.Digest()]
	if u.made == nil {
		u.made = map[string]madeWay{}
	}
	u.made[c.Digest()] = madeWay{network, c, a, time.Now()}
	u.mu.Unlock()
	if had {
		e.keepTry(s, before.network, before.chain, before.a)
	}
	// The application may be gone before more is known.
	e.saveTries()
}

// fateOf has c's server told what became of one of its ways on network, by
// the news of it: that it was choked, or stayed healthy, with how long it
// lived and what went over it. Of one of which nothing is known, only that
// it connected, if it was not told so.
func (e *Engine) fateOf(s *session, network string, c config.Chain, n transport.WayNews) {
	a := attempt{proof: proof{lived: n.Lived, count: n.Count}, shown: n.Shown, short: n.Short}
	if n.Short != nil && n.Held {
		// One row is told of it, once it is over: what it says is of all its connections.
		e.shortSoFar(network, c, n)
		return
	}
	switch {
	case n.Choked, n.Lost && n.Counted && (n.Lived < transport.YoungFor || n.Received < transport.ProofSize):
		// Silent while another answered; or cut soon.
		a.err, a.proof.health = errChoked, choked
	case n.Lost && n.Told && n.Short == nil, !n.Lost && !n.Held && !n.Left:
		return // told so; or made just now
	case n.Received >= transport.ProofSize && (!n.Lost || n.Counted):
		a.proof.health = healthy
	}
	d := c.Digest()
	u := &e.untold
	u.mu.Lock()
	stopped := a.proof.health == choked
	if before, ok := u.told[d]; ok && !n.Made.IsZero() && n.Made.Equal(before.made) && (before.choked || !stopped) {
		u.mu.Unlock()
		return // told so, and let go since
	}
	if !n.Made.IsZero() {
		if u.told == nil || len(u.told) >= 256 {
			u.told = map[string]wayTold{}
		}
		u.told[d] = wayTold{n.Made, stopped}
	}
	m, made := u.made[d]
	if made = made && n.Lane == 0 && (!n.Told || n.Short != nil); made {
		delete(u.made, d)
		a.took, a.phases, a.names, a.texts = m.a.took, m.a.phases, m.a.names, m.a.texts
	}
	u.mu.Unlock()
	if !made && (a.proof.health == healthUnknown || n.Left && n.Lived < transport.YoungFor) {
		return // or one of many, each made anew in time: how many there were is told with the way (limitTold)
	}
	e.keepTry(s, network, c, a)
	s.tellSoon(made && n.Held)
}

// shortSoFar keeps how a way of c's that goes over short connections fares, for its server
// to be told of it all the same where the application is gone before the way is.
func (e *Engine) shortSoFar(network string, c config.Chain, n transport.WayNews) {
	u := &e.untold
	u.mu.Lock()
	if u.made == nil {
		u.made = map[string]madeWay{}
	}
	m, ok := u.made[c.Digest()]
	if !ok {
		m = madeWay{network: network, chain: c}
	}
	m.at = time.Now()
	m.a.proof, m.a.shown, m.a.short = proof{health: healthy, lived: n.Lived, count: n.Count}, n.Shown, n.Short
	u.made[c.Digest()] = m
	u.mu.Unlock()
	e.saveTries()
}

// fateOfChosen has the server told, the session s about to end, what became
// of the way in use, if it was not yet: that it was let go while it answered.
func (e *Engine) fateOfChosen(s *session) {
	if s.index < 0 || s.index >= len(s.held().Chains) {
		return
	}
	if own, ok := ownOf(s.chain); ok && own.Silent == 0 {
		e.fateOf(s, s.network, s.held().Chains[s.index], transport.WayNews{
			Left: true, Addr: own.Addr, Made: own.Made, Lived: max(own.Heard.Sub(own.Made), 0), Received: own.Received, Count: own.Count, Shown: own.Shown, Short: own.Short,
		})
	}
}

// tellTheRest keeps, to be told, the ways that connected and of which
// nothing more is known, the session being over.
func (e *Engine) tellTheRest() {
	u := &e.untold
	u.mu.Lock()
	e.untoldLocked()
	u.list = u.withMade()
	u.made = nil
	u.mu.Unlock()
	e.saveTries()
}

// withMade is the list, with the ways that connected and of which nothing
// more is known yet. Under u.mu.
func (u *untold) withMade() []untoldTry {
	list := slices.Clone(u.list)
	for _, m := range u.made {
		if try, ok := tryOf(m.chain, m.a); ok {
			list = append(list, untoldTry{Peer: m.chain.Peer(), Network: m.network, Try: try, At: m.at})
		}
	}
	return list[max(0, len(list)-untoldMost):]
}

// keepTry keeps a try of chain c on network until c's server is told of it.
func (e *Engine) keepTry(s *session, network string, c config.Chain, a attempt) {
	if one, ok := e.toTell(s, network, c, a); ok {
		e.keepUntold(one)
	}
}

// toTell is what c's server is to be told of a try of chain c on network, if anything is.
func (e *Engine) toTell(s *session, network string, c config.Chain, a attempt) (untoldTry, bool) {
	a.names, a.texts = e.untold.takeNames(network, c, a.names), cmp.Or(a.texts, e.textsOn(network, c))
	if s.settings.NoReport || errors.Is(a.err, errSlept) {
		return untoldTry{}, false
	}
	try, ok := tryOf(c, a)
	if ok && try.OK {
		try.Limit = e.limitTold(network, c, a.proof.count.Ports)
	}
	return untoldTry{Peer: c.Peer(), Network: network, Try: try, At: time.Now()}, ok
}

// keepTold keeps try, of chain c on network, until c's server is told of it.
func (e *Engine) keepTold(c config.Chain, network string, try relay.Try) {
	e.keepUntold(untoldTry{Peer: c.Peer(), Network: network, Try: try, At: time.Now()})
}

// keepUntold keeps tries until their servers are told of them.
func (e *Engine) keepUntold(tries ...untoldTry) {
	u := &e.untold
	u.mu.Lock()
	defer u.mu.Unlock()
	e.untoldLocked()
	u.list = append(u.list, tries...)
	u.list = u.list[max(0, len(u.list)-untoldMost):]
}

// untoldLocked reads what the last run kept, the first time.
func (e *Engine) untoldLocked() {
	u := &e.untold
	if u.loaded {
		return
	}
	u.loaded = true
	if m, ok := e.cfg.Memory.(KeptMemory); ok {
		var kept []untoldTry
		if raw := m.Kept(untoldName); len(raw) > 0 && json.Unmarshal(raw, &kept) == nil {
			u.list = append(kept, u.list...)
		}
	}
}

// saveTries writes the tries not told yet to the memory.
func (e *Engine) saveTries() {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	u := &e.untold
	u.mu.Lock()
	e.untoldLocked()
	raw, err := json.Marshal(u.withMade())
	u.mu.Unlock()
	if err == nil {
		err = m.Keep(untoldName, raw)
	}
	if err != nil {
		e.log.Debug("the tries not told to the server yet could not be kept", "err", err)
	}
}

// takeTries takes the tries towards peer on network not told yet, the
// newest triesTold of them.
func (e *Engine) takeTries(peer, network string, now time.Time) []untoldTry {
	u := &e.untold
	u.mu.Lock()
	defer u.mu.Unlock()
	e.untoldLocked()
	var taken, left []untoldTry
	for _, t := range u.list {
		switch {
		case t.stale(now):
		case t.Peer == peer && t.Network == network:
			taken = append(taken, t)
		default:
			left = append(left, t)
		}
	}
	u.list = left
	return taken[max(0, len(taken)-triesTold):]
}

// checked notes how a try of chain i made while connected ended: in what
// the ways did here lately (fresh.go), and to be told to its server. Choked
// is one that was silent while the way in use answered (measureWay).
func (e *Engine) checked(s *session, network string, chains []config.Chain, i int, a attempt) {
	e.limitProved(network, chains[i], a)
	e.noteTry(network, chains, i, a, time.Now())
	e.keepTry(s, network, chains[i], a)
	s.tellSoon(false)
}

// noteTry counts how a try of chain i ended in what the ways did here
// lately: one that was made and of which it is not known whether it carries
// counts for nothing.
func (e *Engine) noteTry(network string, chains []config.Chain, i int, a attempt, now time.Time) {
	switch {
	case errors.Is(a.err, errChoked):
		e.note(network, chains[i], failedOnce, now)
		e.noteCarried(network, chains, chains[i], false, now)
	case a.err != nil:
		e.noteRace(network, chains, -1, []failureOf{{i, a.err}}, now)
	case a.proof.counts():
		e.note(network, chains[i], connectedOnce, now)
	}
}

// tellSoon has the server told of what was tried: now, or, not now, a while
// after it was last told.
func (s *session) tellSoon(now bool) {
	select {
	case s.tell <- now:
	default:
	}
}

// keepTelling tells the server of the chain in use what was tried towards
// it, for as long as the session lasts.
func (e *Engine) keepTelling(s *session) {
	defer s.work.Done()
	var last time.Time
	var due <-chan time.Time
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-s.tell:
			switch {
			case now:
				due = time.After(0)
			case due == nil:
				due = time.After(time.Until(last.Add(knob(&tellEvery))))
			}
			continue
		case <-due:
			due = nil
		}
		last = time.Now()
		if !e.tellTries(s) {
			due = time.After(knob(&tellEvery))
		}
	}
}

// tellTries tells the server of the chain in use of the tries towards it on
// this network. It returns false where it is to be told again later.
func (e *Engine) tellTries(s *session) bool {
	look := make(chan lookReply, 1)
	if err := e.send(s.ctx, command{look: look}); err != nil {
		return true
	}
	at := <-look
	if at.err != nil || at.gen != s.gen || at.index < 0 || at.index >= len(at.profile.Chains) {
		return true // told once connected again
	}
	ch, network := e.out.active(), e.netNow()
	peer := at.profile.Chains[at.index].Peer()
	if ch == nil || peer == "" {
		return true
	}
	taken := e.takeTries(peer, network, time.Now())
	if len(taken) == 0 {
		return true
	}
	r := relay.Report{Engine: version.Version, OS: runtime.GOOS, Operator: operatorOf(network)}
	for _, t := range taken {
		r.Tries = append(r.Tries, t.Try)
	}
	err := sendReport(s.ctx, ch, r)
	if err == nil || transport.CodeOf(err) == transport.DialCommandNotSupported {
		e.saveTries()
		return true
	}
	if s.ctx.Err() == nil {
		e.log.Debug("how the ways did could not be told to the server yet", "err", err)
	}
	u := &e.untold
	u.mu.Lock()
	u.list = append(taken, u.list...)
	u.list = u.list[max(0, len(u.list)-untoldMost):]
	u.mu.Unlock()
	return false
}

// reporter is a stage that can tell its server how the ways did: the
// relay exit.
type reporter interface {
	Report(context.Context, relay.Report) error
}

// sendReport tells the server of ch how its ways did.
func sendReport(ctx context.Context, ch *chain.Chain, r relay.Report) error {
	for _, st := range ch.Stages() {
		if rp, ok := st.(reporter); ok {
			ctx, cancel := context.WithTimeout(ctx, reportTimeout)
			defer cancel()
			return rp.Report(ctx, r)
		}
	}
	return nil
}
