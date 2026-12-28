// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Ways that hold. A network may let a way to a server be made and then,
// seconds later, stop carrying it. Where it does, it does so to a kind of
// way, not to the server's address: on one line, ways through a CDN, over
// XHTTP and over REALITY went silent a second after they were made, while
// WebRTC, QUIC that begins as STUN, and SSH held to the same address for
// many minutes. And a line that stalls for a few seconds, every way of it
// slow or silent together, has not stopped a way: only a way lost while
// another of its session answered as ways do, or one broken rather than
// silent, counts (transport.WayNews.Counted), and one the engine found
// stopped by making a way of another kind beside it (ways.go).
//
// So the engine notes, for each network, how each kind of way fared at
// each address (a pair: steady.key and kindOf): when a way of it held (was
// up and answering for heldAfter), and when one was lost young
// (transport.YoungFor). A kind rests at an address when one of its ways
// was lost young twice in a row, or two of its forms once each within
// steadyWindow: every form of it there rests together, for restFirst,
// twice as long each time after, to restMax; while it rests it is tried
// at most once, in its best form, and only once the others failed. An
// address rests as a whole only when two kinds or more rest at it and none
// held there within addrHeldWithin: then the kinds of way to it that did
// not hold on the network wait behind the ways over DNS when connecting,
// and are tried one at a time to leave DNS.
const (
	youngIncident  = 3 * time.Second
	steadyWindow   = 2 * time.Minute
	restFirst      = 2 * time.Minute
	restMax        = 20 * time.Minute
	addrHeldWithin = 30 * time.Minute
	// heldWithin: a kind of way that held on a network within it is one
	// that holds there.
	heldWithin = 3 * time.Hour
)

// heldAfter is how long a way is up and answering to count as one that
// held (transport.Env.HeldAfter): the chosen way's further connections,
// and a way kept ready beside it, wait for it too.
var heldAfter = time.Minute

// A network is unsteady while ways keep being lost there, whatever
// address and kind: unsteadyLosses counted losses of ways that lived less
// than unsteadyLived, within unsteadyWithin. Then the way in use is not
// changed for a faster one, nor the others checked (best.go, check.go),
// until it has been calm for calmFor. A way is kept ready beside it all the
// same: where connections are stopped one after the other, it is most
// needed.
const (
	unsteadyLosses = 3
	unsteadyWithin = 10 * time.Minute
	unsteadyLived  = 5 * time.Minute
	calmFor        = 10 * time.Minute
)

// What the engine says of the ways in use (Status.Steadiness).
const (
	// SteadyMoved: a kind of way, or every way to an address of the
	// server, does not hold on this network; another carries the session.
	SteadyMoved = "moved"
	// SteadyNot: the ways do not hold, and no other way carries the
	// session.
	SteadyNot = "unsteady"
)

// steady is what is known of the ways that hold, by network.
type steady struct {
	mu sync.Mutex
	// learned is the address each server's host was last reached at.
	learned map[string]netip.Addr
	nets    map[string]*netSteady
}

type netSteady struct {
	pairs  map[string]*pairAt  // by pair: key + " " + kind
	chains map[string]*chainAt // by chain digest
	addrs  map[string]*addrAt  // by key
	// lost: the last connection there was lost (well.go).
	lost bool
	// losses are when counted ways that lived less than unsteadyLived
	// were lost (one for losses within youngIncident), within
	// unsteadyWithin; and guarded, until when the network is unsteady.
	losses  []time.Time
	guarded time.Time
	// choked is when a way of each kind (limitKind) was last stopped within
	// transport.YoungFor.
	choked map[string]time.Time
}

// pairAt is how a kind of way fared at an address.
type pairAt struct {
	young []youngLoss // lost young, within steadyWindow
	tried time.Time   // when a way of it was last made, or tried
	held  time.Time   // when one last held
	// lastYoung is when one was last lost young.
	lastYoung time.Time
	// few is when a connection of it was last stopped after few packets (goshort.go).
	few   time.Time
	until time.Time // resting until
	rests int       // how often it rested
	// triedResting is when it was tried while it rested: once a rest.
	triedResting time.Time
	// carried is what the last of them lost young had brought.
	carried uint64
	// byDNS: it rests for having been stopped while a way over DNS
	// answered (stoppedByDNS); it is not tried to leave DNS meanwhile.
	byDNS bool
}

type youngLoss struct {
	at    time.Time
	chain string
}

// chainAt is how a chain fared.
type chainAt struct {
	inRow int       // its ways lost young in a row
	last  time.Time // the last of them
	held  time.Time // when one of its ways last held
	stood stood     // how it did when it last did well as the one in use
}

// addrAt is an address that rests as a whole.
type addrAt struct {
	until time.Time
	rests int
}

// kindOf is the kind of way c is: its session stage's type, and where its
// form is another protocol on the wire, the form too: QUIC that begins as
// STUN, as DNS or with what was written for the network, scrambled TCP that begins
// unevenly, XHTTP over HTTP/3, begun as one of those or not, or without TLS, WebRTC through relays; or where a filter is not to
// read the server's name in it: encrypted, behind a decoy, with an urgent byte in
// it, or in two pieces (hellos.Hides). The other forms of TLS (whole, in pieces, the
// name in pieces) are one kind.
func kindOf(c config.Chain) string {
	if c.Session == nil {
		return c.Stages()
	}
	switch f := c.Session.Form(); f {
	case config.FormSTUN, config.FormDNS, config.FormUneven, config.FormH3, config.FormH3STUN, config.FormH3DNS, config.FormOwn, config.FormH3Own, config.FormPlain, config.FormRelay, config.FormECH, config.FormH3ECH,
		config.FormDecoy, config.FormOOB, config.FormSplit, config.FormDisorder, config.FormRecords:
		return c.Session.Type + "·" + f
	}
	return c.Session.Type
}

// familyOf is what c's kind of way is on the wire, more broadly: "quic" for
// every way over QUIC, however its packets begin, XHTTP over HTTP/3 among
// them; "tls" for every one that is TLS over TCP; else the session's type.
// What a network does to one it mostly does to the others of its family.
func familyOf(c config.Chain) string {
	if c.Session == nil {
		return c.Stages()
	}
	switch c.Session.Type {
	case "quic":
		return "quic"
	case "xhttp":
		switch c.Session.Form() {
		case config.FormH3, config.FormH3STUN, config.FormH3DNS, config.FormH3Own, config.FormH3ECH:
			return "quic"
		}
		return "tls"
	case "tls", "reality", "cdn":
		return "tls"
	}
	return c.Session.Type
}

func (st *steady) net(network string) *netSteady {
	if st.nets == nil {
		st.nets = map[string]*netSteady{}
	}
	n := st.nets[network]
	if n == nil {
		n = &netSteady{pairs: map[string]*pairAt{}, chains: map[string]*chainAt{}, addrs: map[string]*addrAt{}}
		st.nets[network] = n
	}
	return n
}

func (n *netSteady) pair(k string) *pairAt {
	p := n.pairs[k]
	if p == nil {
		p = &pairAt{}
		n.pairs[k] = p
	}
	return p
}

func (n *netSteady) chain(d string) *chainAt {
	c := n.chains[d]
	if c == nil {
		c = &chainAt{}
		n.chains[d] = c
	}
	return c
}

// keyLocked is where chain c goes, to tell ways to the same place: the
// address its server's host was reached at, the host itself while that
// is not known; "" for a way over DNS, or one that names no server. Under
// st.mu.
func (st *steady) keyLocked(c config.Chain) string {
	if c.OverDNS() {
		return ""
	}
	host := c.Server()
	if host == "" {
		return ""
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().String()
	}
	if a, ok := st.learned[host]; ok {
		return a.String()
	}
	return host
}

// key is keyLocked, locking.
func (st *steady) key(c config.Chain) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.keyLocked(c)
}

// pairOf is c's kind of way at its address, "" for a way over DNS or one
// that names no server. Under st.mu.
func (st *steady) pairOf(c config.Chain) string {
	k := st.keyLocked(c)
	if k == "" {
		return ""
	}
	return k + " " + kindOf(c)
}

// forget has nothing be known of how c, and its kind at its address, fared on network.
func (st *steady) forget(network string, c config.Chain) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if ns := st.nets[network]; ns != nil {
		delete(ns.chains, c.Digest())
		delete(ns.pairs, st.pairOf(c))
	}
}

// rested is what news of a way made of a kind at an address.
type rested struct {
	key, kind string
	until     time.Time
	for_      time.Duration
	// addr: the address rests as a whole too.
	addr bool
}

// news takes what the stage of chain c tells of one of its ways on
// network, at now. It returns the kind that came to rest by it, if one
// did.
func (st *steady) news(network string, c config.Chain, n transport.WayNews, now time.Time) (rested, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if c.OverDNS() {
		return rested{}, false
	}
	if host := c.Server(); host != "" && n.Addr.IsValid() {
		if st.learned == nil {
			st.learned = map[string]netip.Addr{}
		}
		if len(st.learned) >= 256 {
			clear(st.learned)
		}
		st.learned[host] = n.Addr.Unmap()
	}
	key := st.keyLocked(c)
	if n.Addr.IsValid() {
		key = n.Addr.Unmap().String()
	}
	if key == "" {
		return rested{}, false
	}
	ns := st.net(network)
	p := ns.pair(key + " " + kindOf(c))
	ch := ns.chain(c.Digest())
	switch {
	case n.Held:
		p.held, ch.held, ch.inRow = now, now, 0
		return rested{}, false
	case !n.Lost:
		p.tried = now
		return rested{}, false
	}
	if !n.Counted {
		// Lost while the line may have been stalling: it tells nothing
		// of the way.
		return rested{}, false
	}
	if n.Lived < unsteadyLived {
		st.lossLocked(ns, now)
	}
	if n.Lived >= transport.YoungFor {
		ch.inRow = 0
		return rested{}, false
	}
	p.carried = n.Received
	return st.youngLocked(ns, key, kindOf(c), c.Digest(), now)
}

// youngLocked counts a way of chain digest, of kind at key, lost young on
// ns at now: losses within youngIncident of the chain's last are one (a
// session's lanes are lost together). Under st.mu.
func (st *steady) youngLocked(ns *netSteady, key, kind, digest string, now time.Time) (rested, bool) {
	ch := ns.chain(digest)
	if !ch.last.IsZero() && now.Sub(ch.last) < youngIncident {
		return rested{}, false
	}
	ch.last = now
	ch.inRow++
	p := ns.pair(key + " " + kind)
	p.lastYoung = now
	p.young = slices.DeleteFunc(p.young, func(y youngLoss) bool { return now.Sub(y.at) >= steadyWindow })
	p.young = append(p.young, youngLoss{now, digest})
	forms := map[string]bool{}
	for _, y := range p.young {
		forms[y.chain] = true
	}
	if now.Before(p.until) || (ch.inRow < 2 && len(forms) < 2) {
		return rested{}, false
	}
	r := p.rest(key, kind, now)
	// The address rests as a whole once two kinds or more rest at it and
	// none held there lately.
	resting, held := 0, false
	for k, q := range ns.pairs {
		if keyOfPair(k) != key {
			continue
		}
		if now.Before(q.until) {
			resting++
		}
		if !q.held.IsZero() && now.Sub(q.held) < addrHeldWithin {
			held = true
		}
	}
	if a := ns.addrs[key]; resting >= 2 && !held && (a == nil || !now.Before(a.until)) {
		if a == nil {
			a = &addrAt{}
			ns.addrs[key] = a
		}
		a.until = now.Add(min(restFirst<<min(a.rests, 8), restMax))
		a.rests++
		r.addr = true
	}
	return r, true
}

// rest has the pair, of kind at key, rest from now: for restFirst, twice as
// long each time after, to restMax.
func (p *pairAt) rest(key, kind string, now time.Time) rested {
	d := min(restFirst<<min(p.rests, 8), restMax)
	p.rests++
	p.until, p.young, p.triedResting, p.byDNS = now.Add(d), nil, time.Time{}, false
	return rested{key: key, kind: kind, until: p.until, for_: d}
}

// stoppedByDNS has c's kind of way rest at its address on network, as one
// that the network stops a little after it is made: the session's way of
// it went silent having carried little, no other way answered, and one over
// DNS did. It rests from the first time: made again, it would connect,
// carry as little, and leave the session waiting once more.
func (st *steady) stoppedByDNS(network string, c config.Chain, now time.Time) (rested, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	key := st.keyLocked(c)
	if key == "" {
		return rested{}, false
	}
	p := st.net(network).pair(key + " " + kindOf(c))
	var r rested
	fresh := !now.Before(p.until)
	if fresh {
		r = p.rest(key, kindOf(c), now)
	}
	p.byDNS = true
	return r, fresh
}

// stoppedShort has c's kind of way rest at its address on network from the first
// time, one of it having been stopped soon after it was taken for one that
// carries (short.go).
func (st *steady) stoppedShort(network string, c config.Chain, now time.Time) (rested, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	key := st.keyLocked(c)
	if key == "" {
		return rested{}, false
	}
	p := st.net(network).pair(key + " " + kindOf(c))
	if now.Before(p.until) {
		return rested{}, false
	}
	return p.rest(key, kindOf(c), now), true
}

// restsByDNS reports whether c's kind rests at its address on network for
// having been stopped while a way over DNS answered.
func (st *steady) restsByDNS(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && p.byDNS && now.Before(p.until)
}

// keyOfPair is the address of a pair.
func keyOfPair(pair string) string {
	for i := len(pair) - 1; i >= 0; i-- {
		if pair[i] == ' ' {
			return pair[:i]
		}
	}
	return pair
}

// cut counts chain c's own way, own, as stopped on network: it went silent
// while a way of another kind, made beside it, answered (ways.go).
func (st *steady) cut(network string, c config.Chain, own transport.OwnWay, now time.Time) (rested, bool) {
	lived := max(own.Heard.Sub(own.Made), 0)
	return st.news(network, c, transport.WayNews{Lost: true, Addr: own.Addr, Lived: lived, Counted: true}, now)
}

// lost notes that the session had to leave the way in use on network (it
// was down while another carried it), as a way lost.
func (st *steady) lost(network string, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lossLocked(st.net(network), now)
}

// lossLocked counts a loss on ns (losses within youngIncident are one).
// Under st.mu.
func (st *steady) lossLocked(ns *netSteady, now time.Time) {
	ns.losses = slices.DeleteFunc(ns.losses, func(t time.Time) bool { return now.Sub(t) >= unsteadyWithin })
	if k := len(ns.losses); k > 0 && now.Sub(ns.losses[k-1]) < youngIncident {
		return
	}
	ns.losses = append(ns.losses, now)
	if len(ns.losses) >= unsteadyLosses || now.Before(ns.guarded) {
		ns.guarded = now.Add(calmFor)
	}
}

// unsteady reports whether ways keep being lost on network lately.
func (st *steady) unsteady(network string, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if n := st.nets[network]; n != nil {
		return now.Before(n.guarded)
	}
	return false
}

// pairAtLocked is how c's kind fared at its address on network: nil where
// nothing is known. Under st.mu.
func (st *steady) pairAtLocked(network string, c config.Chain) *pairAt {
	ns, ok := st.nets[network]
	if !ok {
		return nil
	}
	pair := st.pairOf(c)
	if pair == "" {
		return nil
	}
	return ns.pairs[pair]
}

// kindRests reports whether c's kind of way rests at its address on
// network.
func (st *steady) kindRests(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && now.Before(p.until)
}

// carries reports whether the last way of c's kind that was lost young at
// c's address on network had brought as much as a way is filled with
// (prove.go): stopped, and made again each time, it carries more than a way
// over DNS does.
func (st *steady) carries(network string, c config.Chain) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && !p.lastYoung.IsZero() && p.carried >= transport.ProofSize
}

// addrRests reports whether c's address rests as a whole on network: not to a
// way through a CDN in a form in which a filter is not to read its name, as what is
// stopped there is what the others show.
func (st *steady) addrRests(network string, c config.Chain, now time.Time) bool {
	if throughCDN(c) && !showsItself(c) {
		return false
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	a, ok := ns.addrs[st.keyLocked(c)]
	return ok && now.Before(a.until)
}

// kindHeld reports whether a way of c's kind, at any address, held on
// network within heldWithin.
func (st *steady) kindHeld(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	kind := kindOf(c)
	for k, p := range ns.pairs {
		if !p.held.IsZero() && now.Sub(p.held) < heldWithin && k[len(keyOfPair(k))+1:] == kind {
			return true
		}
	}
	return false
}

// tried reports whether a way of c's kind was made, held or lost at c's
// address on network.
func (st *steady) tried(network string, c config.Chain) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && (!p.tried.IsZero() || !p.held.IsZero() || !p.lastYoung.IsZero())
}

// youngHere reports whether a way of c's kind at c's address was lost
// young on network and none held there since.
func (st *steady) youngHere(network string, c config.Chain) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && !p.lastYoung.IsZero() && p.held.Before(p.lastYoung)
}

// chokedWithin is for how long it is known that ways of a kind were stopped within seconds
// (chokedAt).
const chokedWithin = time.Hour

// noteChoked notes that a way of c's was stopped on network within seconds, now.
func (st *steady) noteChoked(network string, c config.Chain, now time.Time) {
	kind, _ := limitKind(c)
	if kind == "" {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	ns := st.net(network)
	if ns.choked == nil {
		ns.choked = map[string]time.Time{}
	}
	ns.choked[strings.TrimSuffix(kind, ownPorts)] = now
}

// chokedAt is when a way of c's kind, however it begins and to whatever server, was last so on
// network, within chokedWithin; zero for never.
func (st *steady) chokedAt(network string, c config.Chain, now time.Time) time.Time {
	kind, _ := limitKind(c)
	st.mu.Lock()
	defer st.mu.Unlock()
	if ns := st.nets[network]; ns != nil {
		if at := ns.choked[strings.TrimSuffix(kind, ownPorts)]; now.Sub(at) < chokedWithin {
			return at
		}
	}
	return time.Time{}
}

// noteFew notes that a connection of c's kind to c's address was stopped after few packets on
// network, now.
func (st *steady) noteFew(network string, c config.Chain, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if k := st.pairOf(c); k != "" {
		st.net(network).pair(k).few = now
	}
}

// fewHere reports whether one was within fewFor.
func (st *steady) fewHere(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && !p.few.IsZero() && now.Sub(p.few) < fewFor
}

// restsFor reports whether c is not to be tried on network but once the
// others failed: its kind rests at its address, or its address rests and
// its kind did not hold on the network.
func (st *steady) restsFor(network string, c config.Chain, now time.Time) bool {
	return st.kindRests(network, c, now) || st.addrRests(network, c, now) && !st.kindHeld(network, c, now)
}

// rests reports whether any of chains' kinds, or addresses, rest on
// network.
func (st *steady) rests(network string, chains []config.Chain, now time.Time) bool {
	for _, c := range chains {
		if st.kindRests(network, c, now) || st.addrRests(network, c, now) {
			return true
		}
	}
	return false
}

// shaky reports whether chain c had a way lost young on network lately
// (steadyWindow), and none held since.
func (st *steady) shaky(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	ch, ok := ns.chains[c.Digest()]
	return ok && !ch.last.IsZero() && now.Sub(ch.last) < steadyWindow && ch.held.Before(ch.last)
}

// leave reports whether the session is to move off chain c on network:
// its ways were lost young lately, and its kind rests at its address, or
// the address rests and the kind did not hold on the network.
func (st *steady) leave(network string, c config.Chain, now time.Time) bool {
	if !st.shaky(network, c, now) {
		return false
	}
	return st.kindRests(network, c, now) || st.addrRests(network, c, now) && !st.kindHeld(network, c, now)
}

// triedResting marks c's kind at its address as tried while it rests, at
// now: it is not tried again before its rest ends.
func (st *steady) triedResting(network string, c config.Chain, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if p := st.pairAtLocked(network, c); p != nil && now.Before(p.until) {
		p.triedResting = now
	}
}

// mayTryResting reports whether c's kind at its address, which rests, may
// be tried once more in this rest.
func (st *steady) mayTryResting(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.pairAtLocked(network, c)
	return p != nil && now.Before(p.until) && p.triedResting.IsZero()
}

// netNow is the network the chain in use was built on, as the status has
// it.
func (e *Engine) netNow() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.status.Network
}

// setSteadiness puts what is said of the ways in use in the status.
func (e *Engine) setSteadiness(v string) {
	e.mu.Lock()
	changed := e.status.Steadiness != v
	e.status.Steadiness = v
	e.mu.Unlock()
	if changed {
		e.publishStatus()
	}
}

// wayNews is what the stages of chain c of session s tell of their ways
// (transport.Env.Ways). A way that held is one that carried more than its
// first bytes too: one that only said its own small words for a minute
// tells nothing of what it would carry.
func (e *Engine) wayNews(s *session, c config.Chain) func(transport.WayNews) {
	return func(n transport.WayNews) { e.newsOf(s, e.netNow(), c, n) }
}

// newsOf takes the news n of a way of chain c on network.
func (e *Engine) newsOf(s *session, network string, c config.Chain, n transport.WayNews) {
	now := time.Now()
	if n.Lost && n.Choked {
		if n.Short == nil && n.Lived < transport.YoungFor {
			e.steady.noteChoked(network, c, now)
		}
		e.limitStopped(network, c, n)
		if e.shortable(network, c).Few() > 0 {
			defer s.pokeWays() // it may have to go over short connections
		}
	}
	e.fateOf(s, network, c, n)
	short := n.Short == nil && n.Lost && n.Counted && e.noteShort(network, c, n.Received, n.Lived, now)
	if n.Short == nil && (n.Lost || n.Held) {
		e.noteLong(network, s.held().Chains, c, n.Received)
	}
	if n.Left || n.Held && n.Received < transport.ProofSize {
		return
	}
	if e.helloNews(network, c, n) {
		// It is made again behind another name.
		s.pokeWays()
		return
	}
	e.noteWay(network, c, n, now)
	e.noteLostCarried(network, s.held().Chains, c, n, now)
	r, ok := e.steady.news(network, c, n, now)
	if !ok && short {
		r, ok = e.steady.stoppedShort(network, c, now)
	}
	if !ok {
		return
	}
	e.saidRested(r)
	e.helloStopped(network, c, "")
	s.pokeWays()
}

// wayStopped counts own, a way of chain c on network, as one the network
// stopped: nothing came on it, or only its own small words, while another
// connection answered what it did not; and has the server told so.
func (e *Engine) wayStopped(s *session, network string, c config.Chain, own transport.OwnWay) {
	e.newsOf(s, network, c, transport.WayNews{
		Lost: true, Counted: true, Choked: true, Err: errChoked,
		Addr: own.Addr, Made: own.Made, Lived: max(own.Heard.Sub(own.Made), 0), Carried: own.Carried, Received: own.Received, Count: own.Count, Shown: own.Shown, Idle: own.Idle, Short: own.Short,
	})
}

// saidRested logs that a kind of way came to rest at an address.
func (e *Engine) saidRested(r rested) {
	e.log.Info("a kind of way does not hold at an address of the server on this network: its ways were lost seconds after they were made; it is tried after the others",
		"kind", r.kind, "address", r.key, "for", r.for_.String())
	if r.addr {
		e.log.Info("no kind of way holds at the address on this network lately: the ways to it that did not hold here wait behind the others", "address", r.key)
	}
}
