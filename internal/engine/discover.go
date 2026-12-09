// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/scan"
)

// ResolverMemory is where the engine keeps the resolvers a search found
// for a chain on a network, so that the chain starts from them there the
// next time. The store implements it; a Memory that does not, keeps none.
type ResolverMemory interface {
	// RecallResolvers returns what was found for the chain (by its
	// digest) of a profile on a network, or nothing.
	RecallResolvers(profile, network, chain string) []string
	// RememberResolvers notes what was found.
	RememberResolvers(profile, network, chain string, resolvers []string) error
}

const (
	// reachTimeout bounds the look at whether a chain's own resolvers
	// reach the tunnel's server.
	reachTimeout = 3 * time.Second
	// searchTimeout bounds a search.
	searchTimeout = 45 * time.Second
	// searchEvery is how often one chain may be searched for on one
	// network: a search that found nothing would find nothing again a
	// moment later, and each one shows the tunnel's zone to the
	// resolvers it asks.
	searchEvery = 10 * time.Minute
)

// searches keeps when a chain was last searched for, by profile, network
// and chain.
type searches struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// may reports whether a search may be made now, and notes that it is.
func (s *searches) may(key string, every time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]time.Time{}
	}
	if at, ok := s.last[key]; ok && time.Since(at) < every {
		return false
	}
	s.last[key] = time.Now()
	return true
}

func (e *Engine) resolverMemory() ResolverMemory {
	m, _ := e.cfg.Memory.(ResolverMemory)
	return m
}

// systemResolvers returns the resolvers of the network the device is on.
func (e *Engine) systemResolvers() []string {
	if e.cfg.Resolvers != nil {
		return e.cfg.Resolvers()
	}
	return hostdns.Upstreams()
}

// resolversFor returns chain i of a session as it is to be tried. A chain
// over DNS starts from the resolvers found for it on this network, then
// its own; and when none of those reaches the tunnel's server and the
// settings allow it, others are searched for, and what is found goes
// first. Any other chain is returned as it is.
func (e *Engine) resolversFor(ctx context.Context, s *session, i int, network string) config.Chain {
	c := s.profile.Chains[i]
	t, err := discover.TunnelOf(c)
	if err != nil {
		return c
	}
	digest := c.Digest()
	var remembered []string
	if m := e.resolverMemory(); m != nil {
		remembered = m.RecallResolvers(s.profile.ID, network, digest)
	}
	resolvers := discover.Merge(remembered, t.Resolvers)
	if s.settings.Discovery.Enabled && !discover.Reaches(ctx, t, resolvers, reachTimeout) && ctx.Err() == nil {
		if found := e.search(ctx, s, i, t, resolvers, network, digest); len(found) > 0 {
			resolvers = discover.Merge(found, resolvers)
		}
	}
	if len(remembered) == 0 && len(resolvers) == len(t.Resolvers) {
		return c
	}
	out, err := discover.WithResolvers(c, resolvers)
	if err != nil {
		return c
	}
	return out
}

// search looks for resolvers that carry chain i's tunnel, among those of
// the lists the settings name, and remembers what it finds for this
// network.
func (e *Engine) search(ctx context.Context, s *session, i int, t discover.Tunnel, tried []string, network, digest string) []string {
	if !e.searches.may(s.profile.ID+"\x00"+network+"\x00"+digest, e.searchEvery) {
		e.log.Debug("none of the chain's resolvers reaches the tunnel's server, and it was searched for a short while ago", "chain", i)
		return nil
	}
	candidates, err := discover.Candidates(s.settings.Discovery.Lists, e.systemResolvers, tried)
	if err != nil || len(candidates) == 0 {
		return nil
	}
	e.log.Info("none of the chain's resolvers reaches the tunnel's server: looking for others", "chain", i, "candidates", len(candidates))
	sctx, cancel := context.WithTimeout(ctx, e.searchTimeout)
	defer cancel()
	looked := 0
	found := discover.Find(sctx, t, candidates, discover.Options{Progress: func(done, _ int, _ []scan.Result) { looked = done }})
	if ctx.Err() != nil {
		return nil
	}
	if len(found) == 0 {
		e.log.Warn("no resolver was found that carries the tunnel: its server may be down, or its zone blocked", "chain", i, "tried", looked)
		return nil
	}
	resolvers := discover.Strings(found)
	e.log.Info("found resolvers that carry the tunnel", "chain", i, "found", len(resolvers), "tried", looked)
	if m := e.resolverMemory(); m != nil {
		if err := m.RememberResolvers(s.profile.ID, network, digest, resolvers); err != nil {
			e.log.Debug("the resolvers found could not be noted", "err", err)
		}
	}
	return resolvers
}
