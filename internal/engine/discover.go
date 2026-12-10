// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/scan"
)

// FoundMemory is where the engine keeps what a search found for a chain on
// a network, so that the chain starts from it there the next time: the
// resolvers of a chain over DNS, or the endpoint and noise of WARP over
// WireGuard (under the chain's digest with "wg " in front). The store
// implements it; a Memory that does not, keeps none.
type FoundMemory interface {
	// RecallFound returns what was found for the chain (by its
	// digest) of a profile on a network, or nothing.
	RecallFound(profile, network, chain string) []string
	// RememberFound notes what was found.
	RememberFound(profile, network, chain string, found []string) error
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

func (e *Engine) foundMemory() FoundMemory {
	m, _ := e.cfg.Memory.(FoundMemory)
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
	if m := e.foundMemory(); m != nil {
		remembered = m.RecallFound(s.profile.ID, network, digest)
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
	if m := e.foundMemory(); m != nil {
		if err := m.RememberFound(s.profile.ID, network, digest, resolvers); err != nil {
			e.log.Debug("the resolvers found could not be noted", "err", err)
		}
	}
	return resolvers
}

const (
	// wireGuardSearchTimeout bounds a search for a WireGuard endpoint,
	// and wireGuardCandidates is how many of WARP's addresses and ports
	// it tries with each kind of noise.
	wireGuardSearchTimeout = 30 * time.Second
	wireGuardCandidates    = 48
	// wireGuardProbeTimeout is how long one handshake is waited for.
	wireGuardProbeTimeout = 2 * time.Second
)

// wireGuardFor returns chain i of a session as it is to be tried when it
// is WARP over WireGuard straight over the network, and what was found for
// it if a search found something. It starts from the endpoint and noise
// found for it on this network. When the endpoint does not answer the
// device's handshake, the device is brought back to WireGuard if it is on
// MASQUE, and, if the settings allow it, the chain's endpoint with other
// noise and then other endpoints of WARP's are tried until one answers.
// What answers is remembered once the chain has connected through it (a
// handshake that is answered is not yet data that passes). When a search
// found nothing, the chain is not built: it would wait for a handshake that
// no endpoint gives, and keep what it holds from the next chain meanwhile.
// Any other chain is returned as it is.
func (e *Engine) wireGuardFor(ctx context.Context, s *session, i int, c config.Chain, network string) (config.Chain, foundWay, error) {
	w, err := discover.WireGuardOf(c)
	if err != nil {
		return c, foundWay{}, nil
	}
	key := "wg " + s.profile.Chains[i].Digest()
	if m := e.foundMemory(); m != nil {
		if found := m.RecallFound(s.profile.ID, network, key); len(found) > 0 {
			if out, err := discover.WithWireGuard(c, found); err == nil {
				c = out
				w, _ = discover.WireGuardOf(c)
			}
		}
	}
	if !s.settings.Discovery.Enabled || w.Answers(ctx, wireGuardProbeTimeout) || ctx.Err() != nil {
		return c, foundWay{}, nil
	}
	moved, apiErr := w.ToWireGuard(ctx)
	if apiErr != nil {
		// A device on MASQUE would answer no WireGuard handshake: what
		// the search finds then says nothing of WireGuard.
		e.log.Info("the API could not be asked whether the device is on WireGuard", "chain", i, "err", apiErr)
	} else if moved {
		e.log.Info("the device was on MASQUE and was brought back to WireGuard", "chain", i)
		if w.Answers(ctx, wireGuardProbeTimeout) {
			return c, foundWay{}, nil
		}
	}
	if ctx.Err() != nil || !e.searches.may(s.profile.ID+"\x00"+network+"\x00"+key, e.searchEvery) {
		return c, foundWay{}, nil
	}
	e.log.Info("WARP's WireGuard endpoint does not answer from here: looking for one that does", "chain", i, "endpoint", w.Endpoint.String())
	sctx, cancel := context.WithTimeout(ctx, e.wireGuardSearchTimeout)
	defer cancel()
	found, ok := w.FindWireGuard(sctx, e.wireGuardCandidates(), wireGuardProbeTimeout)
	if ctx.Err() != nil {
		return c, foundWay{}, nil
	}
	if !ok {
		if apiErr != nil {
			e.log.Warn("no WARP endpoint answered the handshake: WireGuard may be blocked here, or the device may be on MASQUE, which the API could not be asked", "chain", i)
		} else {
			e.log.Warn("no WARP endpoint answered the handshake: WireGuard may be blocked here", "chain", i)
		}
		return c, foundWay{}, errNoWireGuard
	}
	noise := "none"
	switch {
	case found.Noise.First != "":
		noise = "a " + found.Noise.First + " packet and random bytes"
	case found.Noise.Count > 0:
		noise = "random bytes"
	}
	e.log.Info("found a WARP endpoint that answers the handshake", "chain", i, "endpoint", found.Endpoint.String(), "noise", noise, "rtt", found.RTT.Round(time.Millisecond).String())
	out, err := discover.WithWireGuard(c, found.Strings())
	if err != nil {
		return c, foundWay{}, nil
	}
	return out, foundWay{key: key, values: found.Strings()}, nil
}

// foundWay is what a search found for a chain, to be remembered under key
// once the chain has carried traffic.
type foundWay struct {
	key    string
	values []string
}

// errNoWireGuard is why a WARP chain over WireGuard is not built when a
// search found no endpoint that answers.
var errNoWireGuard = errors.New("no WARP endpoint answers the WireGuard handshake from here, with or without noise")

const (
	// masqueSearchTimeout bounds a search for a way to a MASQUE endpoint,
	// masqueProbeTimeout one handshake, and masqueCandidates is how many
	// other endpoints are tried in each way.
	masqueSearchTimeout = 30 * time.Second
	masqueProbeTimeout  = 4 * time.Second
	masqueCandidates    = 12
)

// masqueFor returns chain i of a session as it is to be tried when it is
// WARP over MASQUE straight over the network, and what was found for it if
// a search found something. It starts from the way found for it on this
// network. When the endpoint does not present its key as the chain reaches
// it, and the settings allow it, the endpoint is tried with and without a
// server name, with the ClientHello in pieces of other sizes or whole
// (HTTP/2), or with noise before QUIC (HTTP/3), and then other endpoints
// in each way, until one answers. No device is needed for that: a key made
// for the purpose is presented. What answers is remembered once the chain
// has connected through it. When nothing answers, the chain is not built.
// Any other chain is returned as it is.
func (e *Engine) masqueFor(ctx context.Context, s *session, i int, c config.Chain, network string) (config.Chain, foundWay, error) {
	m, err := discover.MASQUEOf(c)
	if err != nil {
		return c, foundWay{}, nil
	}
	key := "mq " + s.profile.Chains[i].Digest()
	if mem := e.foundMemory(); mem != nil {
		if found := mem.RecallFound(s.profile.ID, network, key); len(found) > 0 {
			if out, err := discover.WithMASQUE(c, found); err == nil {
				c = out
				m, _ = discover.MASQUEOf(c)
			}
		}
	}
	if !s.settings.Discovery.Enabled || m.Answers(ctx, masqueProbeTimeout) || ctx.Err() != nil {
		return c, foundWay{}, nil
	}
	if !e.searches.may(s.profile.ID+"\x00"+network+"\x00"+key, e.searchEvery) {
		return c, foundWay{}, nil
	}
	over := "HTTP/3"
	if m.H2 {
		over = "HTTP/2"
	}
	e.log.Info("WARP's MASQUE endpoint does not answer from here: looking for a way that does", "chain", i, "over", over, "endpoint", m.Way.Endpoint.String())
	sctx, cancel := context.WithTimeout(ctx, e.masqueSearchTimeout)
	defer cancel()
	found, ok := m.FindMASQUE(sctx, e.masqueCandidates(m.H2), masqueProbeTimeout)
	if ctx.Err() != nil {
		return c, foundWay{}, nil
	}
	if !ok {
		e.log.Warn("no WARP endpoint answered over MASQUE, in any way tried: it may be blocked here", "chain", i, "over", over)
		return c, foundWay{}, errNoMASQUE
	}
	e.log.Info("found a way to WARP over MASQUE", "chain", i, "over", over, "endpoint", found.Endpoint.String(), "how", found.Describe(m.H2), "rtt", found.RTT.Round(time.Millisecond).String())
	out, err := discover.WithMASQUE(c, found.Strings(m.H2))
	if err != nil {
		return c, foundWay{}, nil
	}
	return out, foundWay{key: key, values: found.Strings(m.H2)}, nil
}

// errNoMASQUE is why a WARP chain over MASQUE is not built when a search
// found no way to an endpoint.
var errNoMASQUE = errors.New("no WARP endpoint answers over MASQUE from here, in any way tried")
