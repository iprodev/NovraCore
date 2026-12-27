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
	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/relay"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
)

// How much a network lets a connection carry before it stops it without a word is
// learned by network and by the kind of way, and kept between runs: of QUIC, how many
// packets each of a server's ports lets through (udpway.Limits), and so of HTTP/3,
// whose server has one port, of each of the device's own; and of what goes over TCP
// (limits.Limits). What is learned of the way to a CDN says nothing of one straight to
// a server, nor the other way about, nor of how the connection begins: all the forms
// of a kind are one. Nothing is learned, or gone by, where the user turned it off
// (config.WaysSettings.Learn).
type learnedLimits struct {
	// said is what the user set (config.WaysSettings.Learn); off, the servers whose owner
	// turned it off for those who set nothing (relay.Hints.Learn), under mu.
	said atomic.Pointer[string]
	mu   sync.Mutex
	off  map[string]bool
	// ports are of what goes over QUIC, and conns of what goes over TCP, by the kind.
	ports map[string]*learnedBy[*udpway.Limits, udpway.Learned]
	conns map[string]*learnedBy[*limits.Limits, limits.Learned]
	// seats count the connections there are over each way of a server (seatsOf).
	seats map[string]*transport.Seats
}

// portsName is what is learned of the ports of QUIC's ways is kept under between runs:
// the others have the kind behind theirs.
const portsName = "ports"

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

// toCDN reports whether c goes through a CDN, over TCP or QUIC.
func toCDN(c config.Chain) bool {
	var o struct {
		Host string `json:"host"`
	}
	json.Unmarshal(c.Session.Options, &o)
	return o.Host != ""
}

// portsOn is what is learned on network of the ports of the ways of kind, "" for QUIC's, to
// the server peer among others; nil where nothing is to be.
func (e *Engine) portsOn(network, kind, peer string) *udpway.Limits {
	if !e.learnsTo(peer) {
		return nil
	}
	p := &e.limits
	p.mu.Lock()
	by := p.ports[kind]
	if by == nil {
		by = &learnedBy[*udpway.Limits, udpway.Learned]{name: portsName, begin: func(kept udpway.Learned, keep func()) *udpway.Limits {
			l := udpway.NewLimits(kept, e.log, keep)
			if strings.HasPrefix(kind, "h3") {
				l.ManyTell() // HTTP/3's; QUIC's own ways do as they did
			}
			if strings.HasSuffix(kind, ownPorts) {
				l.OwnFirst()
			}
			return l
		}}
		if kind != "" {
			by.name += "-" + kind
		}
		if p.ports == nil {
			p.ports = map[string]*learnedBy[*udpway.Limits, udpway.Learned]{}
		}
		p.ports[kind] = by
	}
	p.mu.Unlock()
	return by.here(e, network)
}

// limitsOn is what is learned on network of the connections over TCP of the ways of
// kind, to the server peer among others; nil where nothing is to be.
func (e *Engine) limitsOn(network, kind, peer string) *limits.Limits {
	if kind == "" || !e.learnsTo(peer) {
		return nil
	}
	p := &e.limits
	p.mu.Lock()
	by := p.conns[kind]
	if by == nil {
		by = &learnedBy[*limits.Limits, limits.Learned]{name: "limits-" + kind, begin: func(kept limits.Learned, keep func()) *limits.Limits {
			return limits.New(kept, e.log.With("kind", kind), keep)
		}}
		if p.conns == nil {
			p.conns = map[string]*learnedBy[*limits.Limits, limits.Learned]{}
		}
		p.conns[kind] = by
	}
	p.mu.Unlock()
	return by.here(e, network)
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

// learns gives env what is learned of ways like c's, and the count of their connections.
func (e *Engine) learns(env transport.Env, c config.Chain) transport.Env {
	env.Seats = e.seatsOf(c)
	peer := c.Peer()
	ports, _ := quicKind(c)
	env.PortLimits = func() *udpway.Limits { return e.portsOn(e.networkNow(), ports, peer) }
	env.Firsts = e.firstsOf(c)
	switch kind, over3 := limitKind(c); {
	case over3:
		env.H3Limits = func() *udpway.Limits { return e.portsOn(e.networkNow(), kind, peer) }
	case kind != "":
		env.Limits = func() *limits.Limits { return e.limitsOn(e.networkNow(), kind, peer) }
		env.Whole = inPieces(c)
	}
	return env
}

// limitTold is what c's server is told of what was learned on network of ways like c's,
// ports being how one of them went on over others; nil where nothing was.
func (e *Engine) limitTold(network string, c config.Chain, ports *wire.Ports) *relay.Limit {
	kind, over3 := limitKind(c)
	if ports, ok := quicKind(c); ok {
		kind, over3 = ports, true
	}
	if over3 {
		packets, lived := e.portsOn(network, kind, c.Peer()).Least()
		if packets == 0 {
			return nil
		}
		out := &relay.Limit{Packets: packets, MS: int(lived.Milliseconds())}
		if ports != nil {
			out.Renewed, out.Stopped = max(ports.Moves-ports.Stops, 0), ports.Stops
		}
		return out
	}
	t := e.limitsOn(network, kind, c.Peer()).Tell()
	if t.Least == (limits.Carried{}) {
		return nil
	}
	return &relay.Limit{Packets: t.Least.Packets, KB: int((t.Least.Bytes + 512) >> 10), MS: int(t.Least.Lived.Milliseconds()), Renewed: t.Anew, Stopped: t.Again}
}

// limitStopped learns from the news n of a way of c that the network stopped, and not
// the line, after how much it did. network is where its connection was made.
func (e *Engine) limitStopped(network string, c config.Chain, n transport.WayNews) {
	kind, over3 := limitKind(c)
	if over3 || n.Short != nil {
		return // of its ports it is learned as they are left; and of short connections by each
	}
	did := limits.Carried{Packets: n.Count.Passed, Bytes: cmp.Or(n.Carried, n.Count.BytesUp+n.Count.BytesDown, n.Received), Lived: n.Lived}
	if e.limitsOn(network, kind, c.Peer()).Stopped(n.Made, n.Idle, did) && did.Many() < limits.Few {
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
