// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"fmt"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/session"
)

// What Routing.Torrents may be.
const (
	TorrentsBlock = "block"
	TorrentsAllow = "allow"
)

// BlocksTorrents reports whether BitTorrent goes nowhere: unless the routing
// allows it, or a rule of its own sends it somewhere. So it is without a routing.
func (r *Routing) BlocksTorrents() bool {
	if r == nil {
		return true
	}
	if r.Torrents == TorrentsAllow {
		return false
	}
	for _, rule := range r.Rules {
		if rule.Outbound == OutboundBlock {
			continue
		}
		for _, p := range rule.Protocol {
			if p == "bittorrent" {
				return false
			}
		}
	}
	return true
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
