// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/iprodev/novracore/firsts"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
)

// What the clients' reports say of the server's ways is told to each
// client that asks (relay command 6), by network: a phone that comes to a
// mobile network, a provider or a country for the first time tries first
// the ways that worked there for the others. A network is named by its
// mobile codes, its provider's number and its country; each is told when
// enough reports came from it.

const (
	// hintsOver is how far back reports count; hintsEvery, how often
	// what they say is worked out again.
	hintsOver  = 14 * 24 * time.Hour
	hintsEvery = 10 * time.Minute
	// hintsRecent is how far back the recent counts go.
	hintsRecent = 6 * time.Hour
	// A network is told when this many reports came from it; at most
	// hintsNetworks are, those most reports came from, with at most
	// hintsWays ways each.
	hintsMinReports = 3
	hintsNetworks   = 64
	hintsWays       = 12
)

// hintsCache is what the reports said, worked out at most every
// hintsEvery.
type hintsCache struct {
	mu       sync.Mutex
	at       time.Time
	networks map[string][]relay.WayDid
}

// hintsFor answers a client's question.
func (s *Server) hintsFor(ctx context.Context) relay.Hints {
	f := s.File()
	h := relay.Hints{Networks: s.hintNetworks(), Learn: f.Learn, Firsts: f.Firsts}
	if p, ok := session.PassOf(ctx); ok {
		if from := s.book.fromOf(p); from.IsValid() {
			h.You.Country = s.countries().Of(from)
			if n, ok := s.networkOf(from); ok {
				h.You.ASN, h.You.ISP = n.ASN, n.Name
			}
		}
	}
	return h
}

func (s *Server) hintNetworks() map[string][]relay.WayDid {
	now := s.now()
	s.hints.mu.Lock()
	defer s.hints.mu.Unlock()
	if s.hints.networks != nil && now.Sub(s.hints.at) < hintsEvery {
		return s.hints.networks
	}
	s.hints.networks = hintsOf(s.reports.recent(now.Add(-hintsOver)), now.Add(-hintsRecent), s.File().Firsts)
	s.hints.at = now
	return s.hints.networks
}

// renew has what the reports say worked out anew when it is asked for next.
func (h *hintsCache) renew() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.networks = nil
}

// hintsOf works out how each way did on each network the reports came
// from, and how it did since recent. given is what is written to go ahead of the ways
// that begin so: a try counts where it was of what is written for its network now.
func hintsOf(reports []Report, recent time.Time, given *firsts.Given) map[string][]relay.WayDid {
	type tally struct {
		did   relay.WayDid
		times []int
	}
	type network struct {
		reports int
		ways    map[string]*tally
	}
	networks := map[string]*network{}
	for _, r := range reports {
		var keys []string
		if r.Operator != "" {
			keys = append(keys, r.Operator)
		}
		if r.ASN != 0 {
			keys = append(keys, "AS"+strconv.FormatUint(uint64(r.ASN), 10))
		}
		if r.Country != "" {
			keys = append(keys, r.Country)
		}
		texts := firsts.Digest(firsts.On(nil, given, keys))
		for _, k := range keys {
			n := networks[k]
			if n == nil {
				n = &network{ways: map[string]*tally{}}
				networks[k] = n
			}
			n.reports++
			for _, t := range r.Tries {
				if t.Way == InboundDNS && t.Form == config.FormDirect {
					continue // no way of its own (Inbound.Direct)
				}
				if t.Texts != texts && (t.Form == config.FormOwn || t.Form == config.FormH3Own) {
					continue // of what was written before, or by the client's user
				}
				id := fmt.Sprintf("%s|%s|%d", t.Way, t.Form, t.Port)
				w := n.ways[id]
				if w == nil {
					w = &tally{did: relay.WayDid{Way: t.Way, Form: t.Form, Port: t.Port}}
					n.ways[id] = w
				}
				lately := !r.Time.Before(recent)
				if t.OK && t.Fate != relay.FateChoked {
					w.did.OK++
					if t.MS > 0 {
						w.times = append(w.times, t.MS)
					}
					if lately {
						w.did.RecentOK++
					}
				} else {
					w.did.Failed++
					if lately {
						w.did.RecentFailed++
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(networks))
	for k, n := range networks {
		if n.reports >= hintsMinReports {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(networks[b].reports, networks[a].reports), cmp.Compare(a, b))
	})
	out := map[string][]relay.WayDid{}
	for _, k := range keys[:min(len(keys), hintsNetworks)] {
		var ways []relay.WayDid
		for _, w := range networks[k].ways {
			if len(w.times) > 0 {
				slices.Sort(w.times)
				w.did.MS = w.times[len(w.times)/2]
			}
			ways = append(ways, w.did)
		}
		slices.SortFunc(ways, func(a, b relay.WayDid) int {
			if c := cmp.Compare(Score(b), Score(a)); c != 0 {
				return c
			}
			return cmp.Or(cmp.Compare(a.MS, b.MS), cmp.Compare(a.Way, b.Way), cmp.Compare(a.Form, b.Form), cmp.Compare(a.Port, b.Port))
		})
		out[k] = ways[:min(len(ways), hintsWays)]
	}
	return out
}

// Score is how well a way did, from 0 to 1: the share of its tries that
// connected, drawn towards one half while there are few.
func Score(w relay.WayDid) float64 {
	return float64(w.OK+1) / float64(w.OK+w.Failed+2)
}
