// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// torrentsProtocol is BitTorrent as a rule's protocol names it.
const torrentsProtocol = "bittorrent"

// NewRouting returns the routing of a new server: BitTorrent goes nowhere, by a rule
// as any other, and all else is reached directly. A machine's provider that is told of
// a user's torrents turns the server off.
func NewRouting() *Routing {
	r := &Routing{}
	r.blockTorrents()
	return r
}

// blockTorrents puts the rule that blocks BitTorrent first, unless there is one about
// it already, whatever it says; and reports whether it did.
func (r *Routing) blockTorrents() bool {
	about := func(rule RoutingRule) bool { return slices.Contains(rule.Protocol, torrentsProtocol) }
	if slices.ContainsFunc(r.Rules, about) {
		return false
	}
	r.Rules = slices.Insert(slices.Clone(r.Rules), 0, RoutingRule{Protocol: []string{torrentsProtocol}, Outbound: OutboundBlock})
	return true
}

// blocksTorrents reports whether a rule has BitTorrent go nowhere: to some destinations
// at least, where it says which, or comes after others.
func (r *Routing) blocksTorrents() bool {
	return slices.ContainsFunc(r.Rules, func(rule RoutingRule) bool {
		return rule.Outbound == OutboundBlock && slices.Contains(rule.Protocol, torrentsProtocol)
	})
}

// blocksTorrents says whether the rules refuse BitTorrent to a destination
// (torrents.Blocks): the first that fits it decides, as for all else.
func (r *routes) blocksTorrents(ctx context.Context, network string, dst transport.Address, name string) bool {
	d, q := r.decide(ctx, router.Query{Network: network, Dst: dst, Name: name, Protocol: torrentsProtocol})
	if d.Action != router.Block {
		return false
	}
	r.tell(ctx, d, q, OutboundBlock)
	return true
}

// ruleForTorrents gives a server that runs for the first time with a rule for
// BitTorrent that rule: on those before it was blocked with no rule that said so (core
// v0.92 and v0.93), or nothing was known of it. It is done once. From then on the
// routing is as its operator has it, and one who takes the rule away is without it.
func (s *Server) ruleForTorrents() {
	s.editing.Lock()
	defer s.editing.Unlock()
	next := *s.File() // but for its routing
	if next.Exit.Mode == ModePipe || s.book.hadTorrentsRule() {
		return
	}
	routing := Routing{}
	if next.Routing != nil {
		routing = *next.Routing
	}
	if !routing.torrentsAllowed && routing.blockTorrents() {
		next.Routing = &routing
		unwritten := next.WriteFile(s.path)
		if err := s.apply(&next); err != nil {
			s.log.Warn("the routing could not be given the rule that blocks BitTorrent", "err", err)
			return
		}
		if unwritten != nil { // it is given again when the server is started again
			s.log.Warn("the rule that blocks BitTorrent could not be written to the file", "err", unwritten)
			return
		}
		s.log.Info("the routing blocks BitTorrent by a rule now, which can be changed as any other")
	}
	s.book.keepTorrentsRule()
	s.book.save(next.statePath(s.dir)) // if it fails it is tried again soon, and said
}

// askerFor says whom a stream is of (routes.who).
func (s *Server) askerFor(ctx context.Context) (who asker) {
	p, ok := session.PassOf(ctx)
	if !ok {
		return asker{}
	}
	who.user, who.device = s.book.whoOf(p)
	who.from, who.inbounds = s.book.whereOf(p)
	return who
}

// whereOf says where the device of a session comes from now, and by which ways: each as its
// type ("ssh") and with its port ("ssh:22"). Those that carry it longest are first.
func (b *book) whereOf(p *session.Pass) (from []netip.AddrPort, inbounds []string) {
	l, ok := p.Value.(*live)
	if !ok {
		return nil, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ways := slices.SortedFunc(maps.Keys(l.ways), func(x, y *wayAt) int { return x.since.Compare(y.since) })
	for _, w := range ways {
		if at, err := netip.ParseAddrPort(w.From); err == nil {
			at = netip.AddrPortFrom(at.Addr().Unmap().WithZone(""), at.Port())
			if !slices.Contains(from, at) {
				from = append(from, at)
			}
		}
		for _, tag := range []string{w.Kind, fmt.Sprintf("%s:%d", w.Kind, w.Port)} {
			if w.Kind != "" && !slices.Contains(inbounds, tag) {
				inbounds = append(inbounds, tag)
			}
		}
	}
	return from, inbounds
}

// whoFor names the user and the device a stream is of, for what is kept of each
// (torrents.Guard).
func (s *Server) whoFor(ctx context.Context) (user, device string) {
	p, ok := session.PassOf(ctx)
	if !ok {
		return "", ""
	}
	return s.book.whoOf(p)
}

// whoOf names the user and the device of a session; a session whose device is not
// known is a device of its own.
func (b *book) whoOf(p *session.Pass) (user, device string) {
	l, ok := p.Value.(*live)
	if !ok {
		return "", fmt.Sprintf("%p", p)
	}
	if l.device == "" {
		return l.account.name, fmt.Sprintf("%p", l)
	}
	return l.account.name, l.device
}

// trackersTag is the list of sites that holds the public trackers of BitTorrent.
const trackersTag = "category-public-tracker"

// isTracker reports whether name is a public tracker's of BitTorrent, as far as
// the lists of sites say. None is until they were read (readTrackers).
func (s *Server) isTracker(name string) bool {
	l := s.trackers.Load()
	return l != nil && l.Has(name)
}

// readTrackers reads the names of the public trackers: from the server's own list
// of sites, or, where that has none, from the one that comes with Novra.
func (s *Server) readTrackers() {
	for _, from := range []geo.Files{{Dir: s.dir}, {}} {
		data, _, err := from.Read(geo.KindSite)
		if err != nil {
			continue
		}
		lists, err := geo.Sites(data, []string{trackersTag})
		if err != nil || len(lists[trackersTag]) == 0 {
			continue
		}
		names, err := router.NewNames(lists[trackersTag])
		if err != nil {
			continue
		}
		s.trackers.Store(names)
		return
	}
	s.log.Warn("the names of the public torrent trackers could not be read: those asked over HTTPS are not known")
}
