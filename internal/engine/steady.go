// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Ways that hold. A network may let a way to a server be made and then,
// seconds later, stop carrying it: the way is made again at once, and lost
// again, and the tunnel is up and carries nothing. Where it is the
// server's address the network does that to, every way to that address
// fares the same, whatever it speaks.
//
// So the engine notes, for each network, the ways lost young
// (transport.YoungFor): by the address they reached, and by chain. Losses
// within youngIncident of each other are one incident (a session's lanes
// are lost together). An address with restAfter incidents within
// steadyWindow rests on that network: ways to other addresses are taken
// first (another kind of way to it next, a way over DNS last), and the
// session moves to one of them while connected, nothing open through the
// tunnel lost. It rests for restFirst, twice as long each time after, to
// restMax. A chain with an incident within steadyWindow is shaky: it is
// not kept beside the one in use, nor moved to.
const (
	youngIncident = 3 * time.Second
	steadyWindow  = 2 * time.Minute
	restAfter     = 2
	restFirst     = 10 * time.Minute
	restMax       = 2 * time.Hour
)

// A network is unsteady while ways keep being lost there, whatever
// address and kind: unsteadyLosses losses of ways that lived less than
// unsteadyLived, within unsteadyWithin. Then more ways are kept ready beside
// the one in use (ways.go), and none is changed for a faster one
// (best.go), until it has been calm for calmFor.
const (
	unsteadyLosses = 3
	unsteadyWithin = 10 * time.Minute
	unsteadyLived  = 5 * time.Minute
	calmFor        = 10 * time.Minute
)

// What the engine says of the ways in use (Status.Steadiness).
const (
	// SteadyMoved: the ways to an address of the server do not hold on
	// this network; a way to another carries the session.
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
	addrs  map[string]*held // by address (steady.key)
	chains map[string]*held // by chain digest
	kinds  map[string]*held // by kind of way, of each address: key + " " + kind
	// losses are when ways that lived less than unsteadyLived were lost
	// (one for losses within youngIncident), within unsteadyWithin; and
	// guarded, until when the network is unsteady.
	losses  []time.Time
	guarded time.Time
}

// held is how ways to one place fared.
type held struct {
	young []time.Time // incidents of ways lost young, within steadyWindow
	until time.Time   // resting until
	rests int         // how often it rested
}

// incident notes a way lost young at now; it reports whether that was a
// new incident.
func (h *held) incident(now time.Time) bool {
	h.young = slices.DeleteFunc(h.young, func(t time.Time) bool { return now.Sub(t) >= steadyWindow })
	if n := len(h.young); n > 0 && now.Sub(h.young[n-1]) < youngIncident {
		return false
	}
	h.young = append(h.young, now)
	return true
}

// recent is how many incidents there were within steadyWindow.
func (h *held) recent(now time.Time) int {
	n := 0
	for _, t := range h.young {
		if now.Sub(t) < steadyWindow {
			n++
		}
	}
	return n
}

func (st *steady) net(network string) *netSteady {
	if st.nets == nil {
		st.nets = map[string]*netSteady{}
	}
	n := st.nets[network]
	if n == nil {
		n = &netSteady{addrs: map[string]*held{}, chains: map[string]*held{}, kinds: map[string]*held{}}
		st.nets[network] = n
	}
	return n
}

func heldOf(m map[string]*held, k string) *held {
	h := m[k]
	if h == nil {
		h = &held{}
		m[k] = h
	}
	return h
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

// kindOf is the kind of way c is (its session stage's type).
func kindOf(c config.Chain) string {
	if c.Session != nil {
		return c.Session.Type
	}
	return c.Stages()
}

// rested is what news of a way made of an address.
type rested struct {
	key   string
	until time.Time
	for_  time.Duration
}

// news takes what the stage of chain c tells of one of its ways on
// network, at now. It returns the address that came to rest by it, if
// one did.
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
	if n.Lost && n.Lived < unsteadyLived {
		st.lossLocked(network, now)
	}
	if !n.Lost || n.Lived >= transport.YoungFor {
		return rested{}, false
	}
	key := st.keyLocked(c)
	if n.Addr.IsValid() {
		key = n.Addr.Unmap().String()
	}
	if key == "" {
		return rested{}, false
	}
	ns := st.net(network)
	heldOf(ns.chains, c.Digest()).incident(now)
	heldOf(ns.kinds, key+" "+kindOf(c)).incident(now)
	h := heldOf(ns.addrs, key)
	if !h.incident(now) || h.recent(now) < restAfter || now.Before(h.until) {
		return rested{}, false
	}
	d := min(restFirst<<min(h.rests, 8), restMax)
	h.rests++
	h.until = now.Add(d)
	h.young = nil
	return rested{key: key, until: h.until, for_: d}, true
}

// lost notes that the session had to leave the way in use on network (it
// was down while another carried it), as a way lost.
func (st *steady) lost(network string, now time.Time) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.lossLocked(network, now)
}

// lossLocked counts a loss on network (losses within youngIncident are
// one). Under st.mu.
func (st *steady) lossLocked(network string, now time.Time) {
	ns := st.net(network)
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

// resting reports whether the address of chain c rests on network.
func (st *steady) resting(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.restingLocked(network, st.keyLocked(c), now)
}

func (st *steady) restingLocked(network, key string, now time.Time) bool {
	if key == "" {
		return false
	}
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	h, ok := ns.addrs[key]
	return ok && now.Before(h.until)
}

// rests reports whether any of chains' addresses rests on network.
func (st *steady) rests(network string, chains []config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, c := range chains {
		if st.restingLocked(network, st.keyLocked(c), now) {
			return true
		}
	}
	return false
}

// shaky reports whether chain c had a way lost young on network lately
// (steadyWindow).
func (st *steady) shaky(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	h, ok := ns.chains[c.Digest()]
	return ok && h.recent(now) > 0
}

// kindShaky reports whether a way of c's kind to c's address was lost
// young on network lately.
func (st *steady) kindShaky(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	h, ok := ns.kinds[st.keyLocked(c)+" "+kindOf(c)]
	return ok && h.recent(now) > 0
}

// leave reports whether the session is to move off chain c on network:
// its ways were lost young lately, and its address rests, or its own were
// lost young again and again.
func (st *steady) leave(network string, c config.Chain, now time.Time) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	ns, ok := st.nets[network]
	if !ok {
		return false
	}
	h, ok := ns.chains[c.Digest()]
	if !ok || h.recent(now) == 0 {
		return false
	}
	return h.recent(now) >= restAfter || st.restingLocked(network, st.keyLocked(c), now)
}

// split parts tries, chains of the profile in the order to try them, into
// those to try first and those whose ways did not hold on network lately
// (their address rests, or they are shaky), to try only once the others
// failed.
func (st *steady) split(network string, chains []config.Chain, tries []int, now time.Time) (first, later []int) {
	for _, i := range tries {
		if i < len(chains) && (st.resting(network, chains[i], now) || st.shaky(network, chains[i], now)) {
			later = append(later, i)
		} else {
			first = append(first, i)
		}
	}
	return first, later
}

// moveOrder is the order the chains of the profile to move the session
// to, off chain from, are taken in, on network: ways to another address
// whose ways hold; then, of the address that rests, one of each kind of
// way not lost young there lately; then ways over DNS. Off chains, those
// of another server, and shaky ones are left out.
func (st *steady) moveOrder(network string, chains []config.Chain, from int, now time.Time) []int {
	peer := chains[from].Peer()
	fromKey := st.key(chains[from])
	var other, kinds, dns []int
	seen := map[string]bool{}
	for i, c := range chains {
		if i == from || c.Off || c.Peer() != peer || st.shaky(network, c, now) {
			continue
		}
		switch key := st.key(c); {
		case c.OverDNS():
			dns = append(dns, i)
		case key != fromKey && !st.resting(network, c, now):
			other = append(other, i)
		case !st.kindShaky(network, c, now) && !seen[key+" "+kindOf(c)]:
			seen[key+" "+kindOf(c)] = true
			kinds = append(kinds, i)
		}
	}
	return append(append(other, kinds...), dns...)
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

// setGuarded says whether more ways are kept ready, the network being
// unsteady (Status.Guarded).
func (e *Engine) setGuarded(v bool) {
	e.mu.Lock()
	changed := e.status.Guarded != v
	e.status.Guarded = v
	e.mu.Unlock()
	if changed {
		e.publishStatus()
	}
}

// wayNews is what the stages of chain c of session s tell of their ways
// (transport.Env.Ways).
func (e *Engine) wayNews(s *session, c config.Chain) func(transport.WayNews) {
	return func(n transport.WayNews) {
		e.noteWay(e.netNow(), c, n, time.Now())
		r, ok := e.steady.news(e.netNow(), c, n, time.Now())
		if !ok {
			return
		}
		e.log.Info("the ways to an address of the server do not hold on this network: each was lost seconds after it was made; ways to other addresses are taken first",
			"address", r.key, "for", r.for_.String())
		select {
		case s.waysPoke <- struct{}{}:
		default:
		}
	}
}
