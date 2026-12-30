// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/limits"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/short"
	"github.com/iprodev/novracore/internal/transport"
)

// Some networks stop every connection over TCP after fewer packets than one can be made
// anew in time for (limits.Few): the server, which does not know of it, sends as many at
// once. Where the chosen chain's are, and no other way is known to carry more, the session
// goes over many short ones, each let go before (package short), in the form that got
// through: that carries almost as one that is not stopped does.
//
// Such ways stay behind the others, before those over DNS: a way that carries on is looked
// for beside them, each filled with more than twice as much as the network stops one after,
// and takes the session as soon as there is one. They are begun one after another, a head
// start apart, as in connecting (keepWays); and one that came to nothing is tried again
// later. And every wholeEvery one whole connection of the chosen chain is tried, and of each
// other kind whose connections were stopped so: if one carries on, the network stops those
// no more.

// Where one way after another comes up in connecting and is stopped after few packets, a way
// that carries on is looked for for lookFirst; then one of those that were stopped is made
// again over short ones, beside the others, which go on (shortBeside). Some of them would
// come to nothing after a minute. The first that connects has the session, and the others are
// tried beside it. (Where too little was stopped so to say that of the network, or not after few
// packets, what hangs is called off in the end: hangs.go.)
//
// And the next time there such a way is tried before those that failed there lately, and
// those not tried there but for one (shortLast).

// wholeEvery is how often a whole connection is tried beside short ones, and lookFirst as
// above.
var (
	wholeEvery = 10 * time.Minute
	lookFirst  = 10 * time.Second
)

// earlyFew: where a connection is stopped after fewer packets than that, by what this end
// counts, short ones may not do either: making each takes most of them, dearSetup, and the
// count may be a few off, up to eight where the network stopped one after 22 to 28. One is
// made again over them only once the others came to nothing, those over DNS among them. It is
// as many fewer where making one is known to take fewer (enough).
var earlyFew = 36

const dearSetup = 21

// enough reports whether short connections of a way may do well, where the network stops one
// after packets, and making one takes setup; 0, that is not known.
func enough(packets, setup int) bool {
	return packets >= knob(&earlyFew)-max(dearSetup-cmp.Or(setup, dearSetup), 0)
}

// lastFirst: one of which each connection would carry no more than the least that is worth it
// (short.Least), XHTTP's in most cases, has its turn after so many times lookFirst: another
// that is stopped a few seconds later may do better. Not where there is none: where nothing is
// left but the next names of ways behind a decoy, which go on beside it.
const lastFirst = 2

// fewFor is for how long it is known at which address connections were stopped after few
// packets (stoppedHere): as long as it is after how many.
const fewFor = 24 * time.Hour

// wholeTimes: a connection that carried more than so many times what one was stopped after
// is not going to be.
const wholeTimes = 2

// wholeFor is for how many bytes, of what a way is filled with, one packet stands that goes
// or comes on it: two bring some 1,300 each, and a third says so.
const wholeFor = 850

// shortable is what was learned on network of the connections of c's way, where it may be
// made of short ones; nil where it never is (staysWhole).
func (e *Engine) shortable(network string, c config.Chain) *limits.Limits {
	if staysWhole(c) {
		return nil
	}
	return e.stoppedAfter(network, c)
}

// staysWhole reports whether c's way is never made of short connections. One over SSH is
// not: making a connection takes 26 packets, of which nothing can be left out the next time,
// and a device that makes a hundred of them in a minute looks like one that guesses
// passwords. Nor is one that begins in pieces, or with its name in pieces, as making each
// would take most of what the network lets one carry.
func staysWhole(c config.Chain) bool {
	return c.Session != nil && c.Session.Type == nsession.SSHName || inPieces(c)
}

// inPieces reports whether the first message of c, a way over TLS, goes in pieces, or its
// name does; so it does where it does not say (formOf).
func inPieces(c config.Chain) bool {
	if roadOf(c) == none && (c.Session == nil || c.Session.Type != nsession.RealityName) {
		return false
	}
	switch formOf(c) {
	case config.FormPieces, config.FormSNI:
		return true
	}
	return false
}

// takenShorts is which servers take short connections, by their keys, as each said when it
// was last connected to, over whatever way; kept between runs. One that never said is asked
// so: a way of its that is of use over such alone is made ahead of those over DNS, and let
// go where the server says that it takes none (errNoShorts).
type takenShorts struct {
	mu      sync.Mutex
	loaded  bool
	servers map[string]takesShort
}

// takesShort is what one server said, and when it was first known to.
type takesShort struct {
	Takes bool      `json:"takes,omitempty"`
	At    time.Time `json:"at"`
}

const (
	// takenName is what that is kept under, and takenMost of how many servers.
	takenName = "short-connections"
	takenMost = 64
)

// errNoShorts is why a way that is of use over short connections alone was not taken.
var errNoShorts = errors.New("the server takes no short connections, and the network stops each of this way's after few packets")

// errShortsToo is why a way that came up over short connections was not taken.
var errShortsToo = errors.New("over short connections the way brought too little in time")

// freshShort reports whether a way of c's that is made now goes over short connections on
// network, and none was seen to carry there yet: what it is filled with is to say (shortsDo).
func (e *Engine) freshShort(network string, c config.Chain) bool {
	return e.shortable(network, c).ShortNew()
}

// shortsDo reports whether ch, a way of c's and the first on network over short connections,
// is of use, did saying how it was filled: all of it came in time, and those are gone on with;
// or it came over one connection, as much as any is filled with, where nothing was left for
// each of the short ones. Making a connection takes much of what the network lets one carry;
// where that is little, or it goes by something else, most are stopped before their share is
// done, and another way does more, one over DNS too. They are left for a while then
// (limits.Limits.NoShort), but where the way is to be taken whatever it brings, nothing else
// having connected (anyWay).
func (e *Engine) shortsDo(network string, c config.Chain, ch *chain.Chain, did proof, anyWay bool) bool {
	if !takesShorts(ch) {
		return true // it is one connection, seen to as any
	}
	lim := e.shortable(network, c)
	switch {
	case did.health == healthy && !lim.NoShorts():
		e.log.Debug("over short connections the way carries", "chain", c.Stages(), "filled KB", did.came>>10, "lived", did.lived.Round(100*time.Millisecond).String())
		lim.ShortDid()
		return true
	case did.health == healthy && did.came >= transport.ProofSize, anyWay:
		return true
	}
	e.log.Info("over short connections the way brought too little in time: it is not taken", "chain", c.Stages(), "filled KB", did.came>>10, "lived", did.lived.Round(100*time.Millisecond).String())
	lim.NoShort()
	return false
}

// loadLocked reads what the last run kept, the first time. Under t.mu.
func (t *takenShorts) loadLocked(e *Engine) {
	if t.loaded {
		return
	}
	t.loaded, t.servers = true, map[string]takesShort{}
	if m, ok := e.cfg.Memory.(KeptMemory); ok {
		if raw := m.Kept(takenName); len(raw) > 0 && json.Unmarshal(raw, &t.servers) != nil || t.servers == nil {
			t.servers = map[string]takesShort{}
		}
	}
}

// serverTakesShorts reports whether the server peer takes short connections, and whether
// that is known.
func (e *Engine) serverTakesShorts(peer string) (takes, known bool) {
	t := &e.takenShorts
	t.mu.Lock()
	defer t.mu.Unlock()
	t.loadLocked(e)
	s, known := t.servers[peer]
	return s.Takes, known
}

// saidNoShorts reports whether the server peer said that it takes no short connections.
func (e *Engine) saidNoShorts(peer string) bool {
	takes, known := e.serverTakesShorts(peer)
	return known && !takes
}

// noteTakes notes whether c's server takes short connections, as ch, a way of c's that came
// up, heard; and reports it.
func (e *Engine) noteTakes(c config.Chain, ch *chain.Chain) bool {
	takes := takesShorts(ch)
	if peer := c.Peer(); peer != "" {
		e.saidTakes(peer, takes)
	}
	return takes
}

// saidTakes notes whether the server peer takes short connections, as it said.
func (e *Engine) saidTakes(peer string, takes bool) {
	t := &e.takenShorts
	t.mu.Lock()
	defer t.mu.Unlock()
	t.loadLocked(e)
	if s, known := t.servers[peer]; known && s.Takes == takes {
		return
	}
	t.servers[peer] = takesShort{takes, time.Now()}
	for len(t.servers) > takenMost {
		oldest := ""
		for p, s := range t.servers {
			if oldest == "" || s.At.Before(t.servers[oldest].At) {
				oldest = p
			}
		}
		delete(t.servers, oldest)
	}
	if m, ok := e.cfg.Memory.(KeptMemory); ok {
		raw, err := json.Marshal(t.servers)
		if err == nil {
			err = m.Keep(takenName, raw)
		}
		if err != nil {
			e.log.Debug("whether a server takes short connections could not be kept", "err", err)
		}
	}
}

// mayGoShort reports whether a way of c's, known to be stopped after few packets on network,
// may go over short connections there: its server takes them, or never said.
func (e *Engine) mayGoShort(network string, c config.Chain) bool {
	return e.shortable(network, c).Few() > 0 && !e.saidNoShorts(c.Peer())
}

// goesWell reports whether a way of c's is of use on network over short connections, more
// than one over DNS: each carries some, or the session goes over them there as it is; and
// they may be tried now, where those of other ways were of no use lately (limits.Turns).
func (e *Engine) goesWell(network string, c config.Chain) bool {
	if !e.mayGoShort(network, c) {
		return false
	}
	lim := e.shortable(network, c)
	_, on := lim.Short()
	setup, _, _ := lim.Setup()
	return on || enough(lim.Few(), setup) && lim.MayGoShort()
}

// formTakes is how many packets more than one whole making a connection in a form takes, for
// where none was made yet: its first message goes in more of them, or one goes ahead of it.
var formTakes = map[string]int{config.FormDisorder: 1, config.FormDecoy: 2, config.FormSplit: 5, config.FormRecords: 9}

// roomFor is how many packets each short connection of c's way has on network for what the
// session carries, as far as is known: those the network lets through, less what making it
// takes; and whether the way comes up there: one of its own connections was stopped after a
// few.
func (e *Engine) roomFor(network string, c config.Chain) (packets int, comes bool) {
	lim := e.shortable(network, c)
	setup, _, _ := lim.Setup()
	if setup == 0 {
		setup = dearSetup + formTakes[formOf(c)]
	}
	_, on := lim.Short()
	return lim.Few() - setup, on || lim.FewOwn() > 0
}

// byRoom has, of the ways of one kind to a server that are of use on network over short
// connections (goesWell), those in a form that leaves each the most room go first, in the
// places that they have in order: of those that come up there, and then of the others. Not
// where the user put the forms in an order of their own.
func (e *Engine) byRoom(network string, chains []config.Chain, order []int) []int {
	places := map[string][]int{}
	for at, i := range order {
		c := chains[i]
		kind, over3 := limitKind(c)
		if kind == "" || over3 || !e.goesWell(network, c) {
			continue
		}
		places[c.Peer()+" "+kind] = append(places[c.Peer()+" "+kind], at)
	}
	for _, at := range places {
		if len(at) < 2 {
			continue
		}
		if _, own := e.hellosOn(network, chains[order[at[0]]].Peer()); own {
			continue
		}
		of := make([]int, len(at))
		for k, p := range at {
			of[k] = order[p]
		}
		slices.SortStableFunc(of, func(a, b int) int {
			na, ca := e.roomFor(network, chains[a])
			nb, cb := e.roomFor(network, chains[b])
			if ca != cb {
				if ca {
					return -1
				}
				return 1
			}
			return cmp.Compare(nb, na)
		})
		for k, p := range at {
			order[p] = of[k]
		}
	}
	return order
}

// takenShort has the ways of c's go over short connections on network from now on, where they
// may (mayGoShort): one is about to have the session. It reports whether they do.
func (e *Engine) takenShort(network string, c config.Chain) bool {
	return e.mayGoShort(network, c) && e.shortable(network, c).GoShort()
}

// stoppedAfter is what was learned on network of the connections of c's way, where they may be
// stopped after so many packets: over TCP. Over HTTP/3 it is after so long, and short is what
// does not live long: that each is made anew before is seen to where they are made
// (limits.Limits.ByTime).
func (e *Engine) stoppedAfter(network string, c config.Chain) *limits.Limits {
	if _, over3 := limitKind(c); over3 {
		return nil
	}
	return e.limitsOf(network, c)
}

// renewedInTime reports whether the connections of c's way, which the network stops after so
// long, are each made anew before: what its ways were lost for is seen to.
func (e *Engine) renewedInTime(network string, c config.Chain) bool {
	if _, over3 := limitKind(c); !over3 {
		return false
	}
	after, _, _ := e.limitsOf(network, c).Renew()
	return after > 0
}

// stoppedHere reports whether ways of c's kind, whose connections are stopped after few packets
// on network, are known to be at c's address too. Of a way none of whose was stopped yet it is
// known by others of its kind alone (limits.Kin), and a network may let those to another
// address of the server's through whole: one where none was tried yet, or none came to nothing,
// is worth a whole connection.
func (e *Engine) stoppedHere(network string, chains []config.Chain, c config.Chain, now time.Time) bool {
	if e.steady.fewHere(network, c, now) {
		return true
	}
	key, kind := e.steady.key(c), kindOf(c)
	return slices.ContainsFunc(chains, func(o config.Chain) bool {
		if o.OverDNS() || kindOf(o) != kind || e.steady.key(o) != key {
			return false
		}
		t := e.tally(network, o, now)
		return t.Failed+t.Young >= triedTally || t.wasShort(now)
	})
}

// overShort reports whether a way of c's on network goes over short connections, once it is
// in use, and after how many packets the network stops one.
func (e *Engine) overShort(network string, c config.Chain) (few int, on bool) {
	few, on = e.shortable(network, c).Short()
	return few, on && !e.saidNoShorts(c.Peer())
}

// stoppedSoon notes that a way of c, which a decoy that showed shown went ahead of, if one did,
// came up in the round and was stopped, having done p, if that was after few packets.
func (r *round) stoppedSoon(c config.Chain, shown string, p proof) {
	kind, over3 := limitKind(c)
	if kind == "" || over3 || (limits.Carried{Packets: p.count.Passed, Bytes: p.came}).Many() >= limits.Few {
		return
	}
	shows := false
	if roadOf(c) != none {
		kind, shows = kind+" "+formOf(c)+" "+shown, showsItself(c)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.few == nil {
		r.few = map[string]bool{}
	}
	r.few[kind], r.nameless = true, r.nameless || !shows
}

// takeShort takes the one of the round's ways that came up and were stopped whose short
// connections would carry the most each, as share says, 0 for one that is not to go over
// such; where enough was seen for that: ways of two kinds, or begun in two forms, or behind
// decoys that showed two names, were stopped so, after few packets, one of them with no name of
// its own to be seen, so that it is not for that.
func (r *round) takeShort(share func(silentWay) int) (w silentWay, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.few) < 2 || !r.nameless {
		return w, false
	}
	best, most := -1, 0
	for k, w := range r.silent {
		if n := share(w); n > most {
			best, most = k, n
		}
	}
	if best < 0 {
		return w, false
	}
	w = r.silent[best]
	r.silent = slices.Delete(r.silent, best, best+1)
	return w, true
}

// shortWay is a way of a round that goes over short connections, beside the others of it:
// ended says what came of it, once, a chain or nil.
type shortWay struct {
	last  chan struct{}
	ended chan chain.Result
}

// shortBeside makes one of the ways of the round, which came up and were stopped after few
// packets, again, over short connections, by try, once another was looked for for lookFirst
// and enough was seen (takeShort); and another of them beside it once that had its head
// start, or came to nothing: it may hang as it is made. The first that connects ends the
// round, by won. It goes on until ctx is done, or the others all came to nothing (last), and
// then what is left of them had its turn.
func (e *Engine) shortBeside(ctx context.Context, s *session, r *round, network string, chains []config.Chain, tries []int, before *stoppedWays, try chain.Try, won func()) *shortWay {
	b := &shortWay{last: make(chan struct{}), ended: make(chan chain.Result, 1)}
	began, more := time.Now(), make(chan struct{}, 1)
	r.oneMore = func() {
		select {
		case more <- struct{}{}:
		default:
		}
	}
	tried, last, names := map[int]bool{}, false, false
	share := func(w silentWay) int {
		lim := e.shortable(network, chains[w.index])
		if lim == nil || tried[w.index] {
			return 0
		}
		packets := limits.Carried{Packets: w.p.count.Passed, Bytes: w.p.came}.Many()
		if few := lim.Few(); few > 0 {
			packets = min(packets, few)
		}
		if setup, _, _ := lim.Setup(); !enough(packets, setup) && !last {
			return 0
		}
		n := shortShare(w.ch, packets)
		if n <= short.Least && !last && !names && time.Since(began) < lastFirst*knob(&lookFirst) {
			return 0
		}
		return n
	}
	s.work.Go(func() {
		under, made := 0, make(chan chain.Result)
		defer func() {
			for ; under > 0; under-- {
				if m := <-made; m.Chain != nil {
					e.shut(m.Chain) // another was first
				}
			}
		}()
		out := chain.Result{Index: -1}
		defer func() { b.ended <- out }()
		first, next, lasts := time.NewTimer(knob(&lookFirst)), time.NewTimer(time.Hour), b.last
		defer first.Stop()
		defer next.Stop()
		for due := true; ; {
			select {
			case <-ctx.Done():
				return
			case <-first.C:
			case <-more:
			case <-next.C:
				due = true
			case <-lasts:
				last, lasts = true, nil
			case m := <-made:
				if under--; m.Chain != nil {
					out = m
					won()
					return
				}
				due = true
			}
			if !due || !last && time.Since(began) < knob(&lookFirst) {
				continue
			}
			names = r.namesLeft(tries)
			w, ok := r.takeShort(share)
			switch {
			case ok:
			case last && under == 0:
				return
			default:
				if left := lastFirst*knob(&lookFirst) - time.Since(began); left > 0 {
					next.Reset(left)
				}
				continue
			}
			tried[w.index], due = true, false
			next.Reset(e.raceAfter)
			under++
			e.log.Info("the ways that connected were stopped after few packets, one after another: one is made again over short connections, beside the others",
				"chain", chains[w.index].Stages(), "after", time.Since(began).Round(100*time.Millisecond).String())
			before.keep([]silentWay{w}, func(int) bool { return true })
			go func() {
				ch, err := try(ctx, w.index)
				if err != nil {
					ch = nil // it is seen to by try
				}
				made <- chain.Result{Index: w.index, Chain: ch}
			}()
		}
	})
	return b
}

// shortShare is how much each short connection of ch's way would carry where the network
// stops one after packets; 0, that its server takes none, or that it is not worth it.
func shortShare(ch *chain.Chain, packets int) int {
	for _, st := range ch.Stages() {
		if s, ok := st.(interface{ ShortShare(packets int) int }); ok {
			return s.ShortShare(packets)
		}
	}
	return 0
}

// takesShorts reports whether ch's server takes short connections.
func takesShorts(ch *chain.Chain) bool {
	for _, st := range ch.Stages() {
		if s, ok := st.(interface{ TakesShorts() bool }); ok {
			return s.TakesShorts()
		}
	}
	return false
}

// inUse tells ch's stages that it is the chain in use now.
func inUse(ch *chain.Chain) {
	for _, st := range ch.Stages() {
		if u, ok := st.(transport.User); ok {
			u.InUse()
		}
	}
}

// goShort has the session go over short connections where the network stops those of the
// chosen chain, at.index, after few packets, and none of extras is known to carry more. One
// that was not stopped itself goes on as it is, whatever is known of others of its kind. It
// reports whether the session goes so, and after how many packets one is stopped.
func (e *Engine) goShort(network string, chains []config.Chain, index int, chosen *chain.Chain, extras []*extra) (few int, on bool) {
	c := chains[index]
	lim := e.shortable(network, c)
	if few, on = lim.Short(); on {
		return few, takesShorts(chosen)
	}
	if few = lim.FewOwn(); few == 0 || !takesShorts(chosen) || e.carriesOn(network, chains, extras, few, time.Now()) != nil || !lim.GoShort() {
		return 0, false
	}
	return few, true
}

// stoppedWays are ways that came up in a round of connecting in which none did that was not
// stopped after its first packets, by their chain: open yet, for it is not known whether it
// was the network or the line that stood still.
type stoppedWays struct {
	mu  sync.Mutex
	all map[int]*silentWay
}

// keep keeps those of ways that keeps says, and lets the others go.
func (w *stoppedWays) keep(ways []silentWay, keeps func(i int) bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, one := range ways {
		if !keeps(one.index) || w.all[one.index] != nil {
			go one.ch.Close()
			continue
		}
		if w.all == nil {
			w.all = map[int]*silentWay{}
		}
		w.all[one.index] = &one
	}
}

// take takes the one of chain i; nil, there is none.
func (w *stoppedWays) take(i int) *silentWay {
	w.mu.Lock()
	defer w.mu.Unlock()
	one := w.all[i]
	delete(w.all, i)
	return one
}

// told tells of each that is left, now that another connection answers, and lets it go.
func (w *stoppedWays) told(tell func(*silentWay)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, one := range w.all {
		go func() {
			defer one.ch.Close()
			tell(one)
		}()
	}
	w.all = nil
}

// letGo lets go of all.
func (w *stoppedWays) letGo() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, one := range w.all {
		one.letGo()
	}
	w.all = nil
}

func (w *silentWay) letGo() {
	if w != nil {
		go w.ch.Close()
	}
}

// shortFromNow has the ways of c's go over short connections on network where was, one of
// them, was stopped after its first packets, as every other way was: ch, the same made
// again, came up, and nothing comes on was still. It reports whether they do from now on.
func (e *Engine) shortFromNow(ctx context.Context, s *session, network string, c config.Chain, ch *chain.Chain, was *silentWay) bool {
	defer was.letGo()
	lim := e.shortable(network, c)
	if _, on := lim.Short(); on || !takesShorts(ch) || !silentSince(ctx, was.ch, was.p.heard) || ctx.Err() != nil {
		return false
	}
	// That others of the way went farther an hour ago says nothing any more: each that came up
	// now was stopped.
	if lim.Otherwise(was.p.heard.Add(-was.p.lived)) && lim.FewOwn() > 0 {
		e.steady.noteFew(network, c, time.Now())
	}
	e.limitProved(network, c, attempt{err: errChoked, proof: was.p})
	if !lim.GoShort() {
		return false
	}
	e.keepTry(s, network, c, attempt{err: errChoked, proof: was.p, shown: shownOf(was.ch)})
	e.steady.mended(network, c)
	return true
}

// carriedOn notes that a way of c's, x, carries on on network, and is about to have the
// session: where its connections were known to be stopped, or others' of its kind, that is
// forgotten of it, or it would go over short ones.
func (e *Engine) carriedOn(network string, c config.Chain, x *extra) {
	lim := e.stoppedAfter(network, c)
	few := lim.Few()
	if own, ok := ownOf(x.ch); ok && few > 0 {
		lim.Opened(max(packetsOf(own), wholeTimes*few))
	}
}

// lastsFor is how long a way of a kind that was stopped within seconds on the network, less
// than an hour ago (chokedWithin), has to have stood to take the session from short
// connections. One over HTTP/3 may carry far more packets than one of those before it is
// stopped, a second or two later: that it did says nothing there.
const lastsFor = 20 * time.Second

// carriesOn is the one of extras that carries on (hasCarried), and stood for long enough where
// others of its kind did not on network; nil, none.
func (e *Engine) carriesOn(network string, chains []config.Chain, extras []*extra, few int, now time.Time) *extra {
	for _, x := range extras {
		if !hasCarried(chains, x, few) {
			continue
		}
		since := x.made
		if at := e.steady.chokedAt(network, chains[x.index], now); at.IsZero() {
			return x
		} else if at.After(since) {
			since = at
		}
		if now.Sub(since) >= lastsFor {
			return x
		}
	}
	return nil
}

// hasCarried reports whether the connection of x, one not over DNS, has carried more than
// wholeTimes few packets, or brought as much as takes so many.
func hasCarried(chains []config.Chain, x *extra, few int) bool {
	if x.index >= len(chains) || chains[x.index].OverDNS() || !standing(x.ch) {
		return false
	}
	own, ok := ownOf(x.ch)
	return ok && own.Short == nil && (x.whole && x.filled >= wholeSize(few) || packetsOf(own) > wholeTimes*few)
}

// packetsOf is how many packets went and came on own, by its bytes where that is not known.
func packetsOf(own transport.OwnWay) int {
	return limits.Carried{Packets: own.Count.Passed, Bytes: max(own.Carried, own.Received)}.Many()
}

// wholeSize is with how much a way is filled to see that it carries on, where another's
// connections are stopped after few packets.
func wholeSize(few int) uint64 { return uint64((wholeTimes*few + few/4) * wholeFor) }

// mended has c's kind not rest at its address on network, though ways of it were lost
// there: what they were lost for is seen to.
func (st *steady) mended(network string, c config.Chain) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if p := st.pairAtLocked(network, c); p != nil {
		p.until, p.young, p.rests = time.Time{}, nil, 0
	}
	ch := st.net(network).chain(c.Digest())
	ch.inRow, ch.last = 0, time.Time{}
}

// tryWholes tries one whole connection beside the session that goes over short ones, on
// network: of the chain in use, index of chains; and where that is stopped after few packets
// still, one of each other kind that was found to be, one after another, the way of each whose
// turn was the longest ago. It returns the first that carries on, which may take the session
// from now on; -1, none does.
func (e *Engine) tryWholes(s *session, network string, chains []config.Chain, index int) int {
	if !s.wholeTried.CompareAndSwap(false, true) {
		return -1 // they are under way
	}
	defer s.wholeTried.Store(false)
	kind, _ := limitKind(chains[index])
	tried := map[string]bool{kind: true}
	others := e.orderFresh(chains, "", network, time.Now())
	slices.SortStableFunc(others, func(a, b int) int {
		return s.wholes[chains[a].Digest()].Compare(s.wholes[chains[b].Digest()])
	})
	for n, i := range append([]int{index}, others...) {
		c := chains[i]
		few, kind := e.stoppedAfter(network, c).Few(), ""
		if kind, _ = limitKind(c); few == 0 || c.Off || c.Peer() != chains[index].Peer() || n > 0 && tried[kind] {
			continue
		}
		tried[kind] = true
		if s.wholes == nil {
			s.wholes = map[string]time.Time{}
		}
		s.wholes[c.Digest()] = time.Now()
		switch {
		case e.tryWhole(s, network, chains, c, few):
			return i
		case s.ctx.Err() != nil || e.netNow() != network:
			return -1
		}
	}
	return -1
}

// tryWhole tries one whole connection of chain c of chains on network, beside the session,
// where one is known to be stopped after few packets. It reports whether it carries on.
func (e *Engine) tryWhole(s *session, network string, chains []config.Chain, c config.Chain, few int) bool {
	did := e.measureWhole(s.ctx, s, c, wholeSize(few))
	if s.ctx.Err() != nil || e.netNow() != network {
		return false
	}
	passed := limits.Carried{Packets: did.proof.count.Passed, Bytes: did.proof.came}.Many()
	switch {
	case did.proof.health == healthy, passed > wholeTimes*few:
		e.stoppedAfter(network, c).Opened(passed)
		e.steady.mended(network, c)
		e.noteLong(network, chains, c, transport.ProofMost)
		e.noteCarried(network, chains, c, true, time.Now())
		return true
	case errors.Is(did.err, errChoked):
		e.log.Debug("a whole connection tried beside short ones was stopped: they are gone on with", append([]any{"chain", c.Stages()}, did.proof.attrs()...)...)
		e.limitProved(network, c, did)
	case did.err != nil:
		e.log.Debug("a whole connection could not be tried beside short ones", "chain", c.Stages(), "err", did.err)
	}
	return false
}

// measureWhole is measureWay, the way filled with size.
func (e *Engine) measureWhole(ctx context.Context, s *session, c config.Chain, size uint64) attempt {
	env := e.envAlone(c)
	env.ProveSize = max(env.ProveSize, size)
	return e.measureWith(ctx, s, c, env)
}

// limitProved learns from a, a way of c's made beside the one in use on network, that was
// stopped as it was filled while that one answered.
func (e *Engine) limitProved(network string, c config.Chain, a attempt) {
	if p := a.proof; errors.Is(a.err, errChoked) && p.asked {
		if p.lived < transport.YoungFor {
			e.steady.noteChoked(network, c, time.Now())
		}
		e.limitStopped(network, c, transport.WayNews{Made: p.heard.Add(-p.lived), Lived: p.lived, Received: p.came, Count: p.count})
	}
}
