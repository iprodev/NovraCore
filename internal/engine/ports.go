// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/relay"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
)

// How much a network lets a connection carry before it stops it without a word is
// learned by network and by way, and kept between runs: of QUIC, how many packets each of a
// server's ports lets through (udpway.Limits); and so of HTTP/3, whose server has one port,
// of each of the device's own, and how long a connection of its lives, and of a tunnel to
// WARP over UDP, whose endpoint has one port too; and of what goes
// over TCP, how much one carries (limits.Limits). A way is one chain of the profile: one
// form, to one server. What is done to one says nothing for certain of another: a network
// may stop one that shows its name and let one that hides it be. But one none of whose was
// stopped yet goes by the most that others of its kind were let carry (limits.Kin,
// udpway.Limits.Guess), a kind being what they are on the wire, however each begins. Nothing
// is learned, or gone by, where the user turned it off (config.WaysSettings.Learn).
type learnedLimits struct {
	// said is what the user set (config.WaysSettings.Learn); off, the servers whose owner
	// turned it off for those who set nothing (relay.Hints.Learn), under mu.
	said atomic.Pointer[string]
	mu   sync.Mutex
	off  map[string]bool
	// ports are of what goes over QUIC or HTTP/3, and conns of what goes over TCP or HTTP/3.
	ports learnedBy[*portsThere, keptWays[udpway.Learned]]
	conns learnedBy[*connsThere, keptWays[limits.Learned]]
	// sizes are how large the packets are that go over QUIC.
	sizes learnedBy[*sizesThere, keptWays[udpway.Sized]]
	// seats count the connections there are over each way of a server (seatsOf).
	seats map[string]*transport.Seats
}

// What is learned of each way's ports, connections and packets is kept under portsName, connsName and
// sizesName between runs. Up to core v0.98.0 what was learned was of all the ways of a kind together,
// kept under oldPorts and oldConns and the kind: it is their first guess.
const (
	portsName = "ports-by-way"
	connsName = "limits-by-way"
	sizesName = "sizes-by-way"
	oldPorts  = "ports"
	oldConns  = "limits-"
)

// portsThere is what was learned on one network of the ports of each way, and connsThere, of
// the connections; before, what a release of before left of all of a kind.
type portsThere struct {
	waysThere[*udpway.Limits, udpway.Learned]
	kinds  map[string][]*udpway.Limits // under mu
	before func(kind string) udpway.Learned
}

// sizesThere is what was learned there of how large each way's packets are to be.
type sizesThere = waysThere[*udpway.Sizes, udpway.Sized]

type connsThere struct {
	waysThere[*limits.Limits, limits.Learned]
	kins   map[string]*limits.Kin // under mu
	turns  *limits.Turns
	hellos *limits.Hellos
	before func(kind string) limits.Learned
}

// ApplyWays takes what the user set of the ways that holds at once, connected or not.
func (e *Engine) ApplyWays(w config.WaysSettings) {
	e.limits.said.Store(&w.Learn)
	e.applyFirsts(w.Firsts)
}

// learnsTo reports whether how much a network lets a connection carry is learned of the ways
// to the server peer: as the user set it, or, where they set nothing, its owner.
func (e *Engine) learnsTo(peer string) bool {
	p := &e.limits
	if said := p.said.Load(); said != nil && *said != "" {
		return *said != config.LearnOff
	}
	return !e.ownerHasOff(peer)
}

// ownerHasOff reports whether the owner of the server peer turned that off for those who set
// nothing.
func (e *Engine) ownerHasOff(peer string) bool {
	p := &e.limits
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.off[peer]
}

// ownerSays takes what the owner of the server peer set (relay.Hints.Learn).
func (e *Engine) ownerSays(peer, learn string) {
	p := &e.limits
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case learn != config.LearnOff:
		delete(p.off, peer)
	case p.off == nil:
		p.off = map[string]bool{peer: true}
	default:
		p.off[peer] = true
	}
}

// ownersSaid takes what the owners of the servers of chains had set when those were last
// asked.
func (e *Engine) ownersSaid(chains []config.Chain) {
	m, ok := e.cfg.Memory.(HintMemory)
	if !ok {
		return
	}
	asked := map[string]bool{"": true}
	for _, c := range chains {
		if peer := c.Peer(); !asked[peer] {
			asked[peer] = true
			h, _ := m.RecallHints(peer)
			e.ownerSays(peer, h.Learn)
		}
	}
}

// limitKind is the kind of way c is, for what is learned of how much one carries; ""
// for one of which nothing is: over DNS, or through something else than the network
// itself.
func limitKind(c config.Chain) (kind string, over3 bool) {
	if c.Session == nil || c.OverDNS() || c.Carrier.Type != carrier.DirectName {
		return "", false
	}
	var o struct {
		HTTP3 bool `json:"http3"`
	}
	json.Unmarshal(c.Session.Options, &o)
	switch t := c.Session.Type; t {
	case nsession.TLSName, nsession.RealityName, nsession.SSHName, nsession.ScrambledName, nsession.CDNName:
		return t, false
	case nsession.XHTTPName:
		kind = t
		if o.HTTP3 {
			kind = "h3"
		}
		if !toCDN(c) {
			kind += "-straight"
		}
		if c.BeginsWithOwn() {
			kind += ownPorts
		}
		return kind, o.HTTP3
	}
	return "", false
}

// ownPorts is, at the end of a kind, that its ways begin with what was written for the
// network (own.go): what a port of theirs lets through is another matter than of those
// that begin as calls do, or as nothing.
const ownPorts = "-own"

// quicKind is limitKind of a way over QUIC; false of another.
func quicKind(c config.Chain) (kind string, ok bool) {
	if c.Session == nil || c.Session.Type != nsession.QUICName || c.Carrier.Type != carrier.DirectName {
		return "", false
	}
	if c.BeginsWithOwn() {
		return "quic" + ownPorts, true
	}
	return "", true
}

// warpKind is limitKind of a tunnel to WARP over UDP; "" of another way.
func warpKind(c config.Chain) string {
	if c.Session == nil && c.Wire == nil && len(c.Via) == 0 && c.Carrier.Type == carrier.DirectName {
		switch c.Exit.Type {
		case exit.WarpWGName:
			return "warp-wg"
		case exit.WarpMASQUEName:
			return "warp-h3"
		}
	}
	return ""
}

// toCDN reports whether c goes through a CDN, over TCP or QUIC.
func toCDN(c config.Chain) bool {
	var o struct {
		Host string `json:"host"`
	}
	json.Unmarshal(c.Session.Options, &o)
	return o.Host != ""
}

// portsOf is what is learned on network of the ports of c's way, over QUIC or HTTP/3, or to
// WARP over UDP; nil where nothing is to be.
func (e *Engine) portsOf(network string, c config.Chain) *udpway.Limits {
	kind, over3 := limitKind(c)
	if quic, ok := quicKind(c); ok {
		kind, over3 = quic, true
	}
	warp := warpKind(c)
	if warp != "" {
		kind, over3 = warp, true
	}
	if !over3 || !e.learnsTo(c.Peer()) {
		return nil
	}
	name := oldPorts
	if kind != "" {
		name += "-" + kind
	}
	p := &e.limits
	p.mu.Lock()
	if p.ports.begin == nil {
		p.ports.name = portsName
		p.ports.begin = func(network string, kept keptWays[udpway.Learned], keep func()) *portsThere {
			return &portsThere{waysThere: waysThere[*udpway.Limits, udpway.Learned]{kept: kept, keep: keep}, kinds: map[string][]*udpway.Limits{},
				before: func(name string) udpway.Learned { return keptOf[udpway.Learned](e, name, network) }}
		}
	}
	p.mu.Unlock()
	there := p.ports.here(e, network)
	there.mu.Lock()
	defer there.mu.Unlock()
	way, fresh := there.ofLocked(c.Digest(), func(kept udpway.Learned, keep func()) *udpway.Limits {
		l := udpway.NewLimits(kept, e.log.With("chain", c.Stages()), keep)
		if strings.HasPrefix(kind, "h3") {
			l.ManyTell() // HTTP/3's; QUIC's own ways do as they did
		}
		if strings.HasSuffix(kind, ownPorts) {
			l.OwnFirst()
		}
		if warp != "" {
			l.ManyTell().OwnFirst().OneAhead() // each begins as the first did
		}
		return l
	})
	if fresh {
		there.kinds[kind] = append(there.kinds[kind], way)
	}
	others := []udpway.Learned{there.before(name)}
	for _, o := range there.kinds[kind] {
		if o != way {
			others = append(others, o.Learned())
		}
	}
	return way.Guess(udpway.Most(others, time.Now()))
}

// limitsOf is what is learned on network of the connections of c's way, over TCP or HTTP/3;
// nil where nothing is to be.
func (e *Engine) limitsOf(network string, c config.Chain) *limits.Limits {
	kind, over3 := limitKind(c)
	if kind == "" || !e.learnsTo(c.Peer()) {
		return nil
	}
	p := &e.limits
	p.mu.Lock()
	if p.conns.begin == nil {
		p.conns.name = connsName
		p.conns.begin = func(network string, kept keptWays[limits.Learned], keep func()) *connsThere {
			var usual time.Time
			for _, l := range kept {
				if l.Usual.After(usual) {
					usual = l.Usual
				}
			}
			return &connsThere{waysThere: waysThere[*limits.Limits, limits.Learned]{kept: kept, keep: keep}, kins: map[string]*limits.Kin{},
				turns: limits.NewTurns(e.log), hellos: limits.NewHellos(usual, e.log),
				before: func(kind string) limits.Learned { return keptOf[limits.Learned](e, oldConns+kind, network) }}
		}
	}
	p.mu.Unlock()
	there := p.conns.here(e, network)
	there.mu.Lock()
	defer there.mu.Unlock()
	kin := there.kins[kind]
	if kin == nil {
		kin = limits.NewKin(there.before(kind))
		there.kins[kind] = kin
	}
	way, _ := there.ofLocked(c.Digest(), func(kept limits.Learned, keep func()) *limits.Limits {
		l := limits.New(kept, e.log.With("chain", c.Stages()), keep)
		if over3 {
			l.ByTime()
		}
		if staysWhole(c) {
			l.Whole() // whatever the last run had it do
		}
		return l.WithHellos(there.hellos).Of(kin, there.turns)
	})
	return way
}

// sizesOf is how large the packets are to be that go over c's way on network, as far as it was learned
// there; nil where nothing is to be.
func (e *Engine) sizesOf(network string, c config.Chain) *udpway.Sizes {
	if _, ok := quicKind(c); !ok || !e.learnsTo(c.Peer()) {
		return nil
	}
	p := &e.limits
	p.mu.Lock()
	if p.sizes.begin == nil {
		p.sizes.name = sizesName
		p.sizes.begin = func(_ string, kept keptWays[udpway.Sized], keep func()) *sizesThere {
			return &sizesThere{kept: kept, keep: keep}
		}
	}
	p.mu.Unlock()
	there := p.sizes.here(e, network)
	there.mu.Lock()
	defer there.mu.Unlock()
	way, _ := there.ofLocked(c.Digest(), func(kept udpway.Sized, keep func()) *udpway.Sizes {
		return udpway.NewSizes(kept, e.log.With("chain", c.Stages()), keep)
	})
	return way
}

// seatsOf counts the connections over c's way of its server, which may let the device have
// only so many at once: with all that go over it, however they begin.
func (e *Engine) seatsOf(c config.Chain) *transport.Seats {
	way, _, port, ok := wayOf(c)
	if !ok || c.Peer() == "" {
		return nil
	}
	var o struct {
		Host string `json:"host"`
	}
	json.Unmarshal(c.Session.Options, &o)
	key := fmt.Sprintf("%s %s:%d %s", c.Peer(), way, port, o.Host)
	p := &e.limits
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.seats[key]
	if s == nil {
		if p.seats == nil {
			p.seats = map[string]*transport.Seats{}
		}
		s = &transport.Seats{}
		p.seats[key] = s
	}
	return s
}

// learns gives env what is learned of c's way, and the count of its connections.
func (e *Engine) learns(env transport.Env, c config.Chain) transport.Env {
	env.Seats = e.seatsOf(c)
	ports := func() *udpway.Limits { return e.portsOf(e.networkNow(), c) }
	if _, ok := quicKind(c); ok || warpKind(c) != "" {
		env.PortLimits = ports
	}
	env.Sizes = func() *udpway.Sizes { return e.sizesOf(e.networkNow(), c) }
	env.Firsts = e.firstsOf(c)
	if kind, over3 := limitKind(c); kind != "" {
		if over3 {
			env.H3Limits = ports
		}
		env.Limits = func() *limits.Limits { return e.limitsOf(e.networkNow(), c) }
		env.Whole = staysWhole(c)
	}
	return env
}

// limitTold is what c's server is told of what was learned on network of c's own way, ports
// being how one connection of it went on over others; nil where nothing was.
func (e *Engine) limitTold(network string, c config.Chain, ports *wire.Ports) *relay.Limit {
	lim := e.limitsOf(network, c)
	t := lim.Tell()
	out := &relay.Limit{Packets: t.Least.Packets, KB: int((t.Least.Bytes + 512) >> 10), MS: int(t.Least.Lived.Milliseconds()), Renewed: t.Anew, Stopped: t.Again, NoShort: int(lim.NoShortFor().Minutes())}
	if t.Least == (limits.Carried{}) {
		packets, lived := e.portsOf(network, c).Least()
		if packets > 0 {
			out.Packets, out.MS = packets, int(lived.Milliseconds())
		}
		if packets > 0 && ports != nil {
			out.Renewed, out.Stopped = max(ports.Moves-ports.Stops, 0), ports.Stops
		}
	}
	if out.Packets == 0 && out.KB == 0 && out.MS == 0 && out.NoShort == 0 {
		return nil
	}
	return out
}

// limitStopped learns from the news n of a way of c that the network stopped, and not
// the line, after how much it did. network is where its connection was made.
func (e *Engine) limitStopped(network string, c config.Chain, n transport.WayNews) {
	if n.Short != nil {
		return // of short connections it is learned by each
	}
	did := limits.Carried{Packets: n.Count.Passed, Bytes: cmp.Or(n.Carried, n.Count.BytesUp+n.Count.BytesDown, n.Received), Lived: n.Lived}
	lim := e.limitsOf(network, c)
	if lim.Stopped(n.Made, n.Idle, did) && !lim.Timed() && did.Many() < limits.Few {
		e.steady.noteFew(network, c, time.Now())
	}
}

// movingOf reports whether ch's own way, silent, is being tried on others of
// its server's ports (transport.Mover): it is not known yet to be stopped.
func movingOf(ch *chain.Chain) bool {
	if ch == nil {
		return false
	}
	for _, st := range ch.Stages() {
		if m, ok := st.(transport.Mover); ok && m.Moving() {
			return true
		}
	}
	return false
}
