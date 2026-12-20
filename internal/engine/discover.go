// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/dnswire"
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

// PinMemory is where the keys WARP's MASQUE endpoints present, learned
// from the API, are kept, by profile; the store is one.
type PinMemory interface {
	// RecallPins returns the keys kept for a profile, in hex.
	RecallPins(profile string) []string
	// RememberPins keeps keys for a profile, with those kept before.
	RememberPins(profile string, pins []string) error
}

// pinLearner is an exit that may learn keys of WARP's MASQUE endpoints
// from the API while it opens its tunnel.
type pinLearner interface {
	LearnedPins() []string
}

// recallPins returns the keys kept for a profile.
func (e *Engine) recallPins(profile string) []string {
	if m, ok := e.cfg.Memory.(PinMemory); ok {
		return m.RecallPins(profile)
	}
	return nil
}

// keepPins keeps the keys the stages of a chain of a profile that
// connected learned.
func (e *Engine) keepPins(profile string, ch *chain.Chain) {
	m, ok := e.cfg.Memory.(PinMemory)
	if !ok {
		return
	}
	for _, st := range ch.Stages() {
		l, ok := st.(pinLearner)
		if !ok {
			continue
		}
		if pins := l.LearnedPins(); len(pins) > 0 {
			if err := m.RememberPins(profile, pins); err != nil {
				e.log.Debug("the endpoint's key could not be kept", "err", err)
			} else {
				e.log.Info("kept the key WARP's MASQUE endpoints present, as the API named it: the API need not be asked for it again", "keys", len(pins))
			}
		}
	}
}

const (
	// reachTimeout bounds the look at whether a chain's own resolvers
	// reach the tunnel's server.
	reachTimeout = 3 * time.Second
	// searchTimeout bounds a search.
	searchTimeout = 45 * time.Second
	// searchSettle is how long a search goes on once it has found enough
	// resolvers, for faster ones.
	searchSettle = 2 * time.Second
	// searchEvery is how often one chain may be searched for on one
	// network: a search that found nothing would find nothing again a
	// moment later, and each one shows the tunnel's zone to the
	// resolvers it asks.
	searchEvery = 10 * time.Minute
)

// searches keeps the searches made for chains, by profile, network and
// chain: when each began and, once it is over, what it found. Within its
// window a search is not made again: what it found is used once, and where
// it found nothing the chain is given up at once.
type searches struct {
	mu   sync.Mutex
	last map[string]*searched
}

// searched is one search. Its outcome is set, under searches.mu, before
// done is closed.
type searched struct {
	at   time.Time
	done chan struct{}
	// found is the way found, as it is remembered; nil when nothing was.
	found []string
	// asIs is that the chain answered as it was, so nothing was looked
	// for: said by a search made ahead of the chain's turn.
	asIs bool
	// used is that what was found was handed to an attempt.
	used bool
	// abandoned is that the search was called off before it was over.
	abandoned bool
	// rationed is that only when it was made is kept (may), and that
	// asking to connect again does not forget it.
	rationed bool
}

// outcome is what a search came to, for the chain whose turn it is.
type outcome struct {
	found []string
	asIs  bool
}

// may reports whether a search may be made now, and notes that one was:
// for resolvers, whose searches show the tunnel's zone to every resolver
// asked, and are made at most once in every, whatever is asked.
func (s *searches) may(key string, every time.Duration) bool {
	rec, fresh := s.begin(key, every)
	if fresh {
		s.mu.Lock()
		rec.rationed = true
		s.mu.Unlock()
		s.end(rec, nil, false)
	}
	return fresh
}

// begin returns the search made for key within every, if there is one,
// or a new one, which the caller is to end or abandon.
func (s *searches) begin(key string, every time.Duration) (*searched, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		s.last = map[string]*searched{}
	}
	if rec, ok := s.last[key]; ok && time.Since(rec.at) < every {
		return rec, false
	}
	rec := &searched{at: time.Now(), done: make(chan struct{})}
	s.last[key] = rec
	return rec, true
}

// end says what a search found: a way, nothing (nil), or that the chain
// answered as it was.
func (s *searches) end(rec *searched, found []string, asIs bool) {
	s.mu.Lock()
	rec.found, rec.asIs = found, asIs
	s.mu.Unlock()
	close(rec.done)
}

// abandon forgets a search that was called off, or that was not needed
// after all: the next one for its chain is made afresh.
func (s *searches) abandon(key string, rec *searched) {
	s.mu.Lock()
	rec.abandoned = true
	if s.last[key] == rec {
		delete(s.last, key)
	}
	s.mu.Unlock()
	close(rec.done)
}

// take waits for a search to be over and returns what it came to: a way
// found is handed out once, and after that counts as nothing found; a
// chain that answered as it was counts once, and the search is forgotten.
// It reports false when the search was called off, or ctx ended first.
func (s *searches) take(ctx context.Context, key string, rec *searched) (outcome, bool) {
	select {
	case <-rec.done:
	case <-ctx.Done():
		return outcome{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case rec.abandoned:
		return outcome{}, false
	case rec.asIs:
		if s.last[key] == rec {
			delete(s.last, key)
		}
		return outcome{asIs: true}, true
	case rec.found != nil && !rec.used:
		rec.used = true
		return outcome{found: rec.found}, true
	}
	return outcome{}, true
}

// forgetNothing forgets the searches for WARP's endpoints that found
// nothing: when the user asks to connect again, they are looked for again.
func (s *searches) forgetNothing() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, rec := range s.last {
		select {
		case <-rec.done:
			if rec.found == nil && !rec.asIs && !rec.rationed {
				delete(s.last, key)
			}
		default:
		}
	}
}

// again says, for the log, when a chain searched for at at may be
// searched for again.
func again(at time.Time, every time.Duration) string {
	return time.Until(at.Add(every)).Round(time.Second).String()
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
// the user's own (settings.dns_tunnel) and its own, or the user's alone
// when they replace its own, without those the user left out; each asked
// in the record type the settings say, or, in auto, first in the one
// learned for it on this network. When none of those reaches the tunnel's
// server and the settings allow it, others are searched for, and what is
// found goes first. Any other chain is returned as it is.
func (e *Engine) resolversFor(ctx context.Context, s *session, i int, network string) config.Chain {
	c := s.profile.Chains[i]
	t, err := discover.TunnelOf(c)
	if err != nil {
		return c
	}
	dt := s.settings.DNSTunnel
	digest := c.Digest()
	own := discover.Merge(dt.Resolvers, t.Resolvers)
	if dt.Replaces() {
		own = dt.Resolvers
	}
	var remembered []string
	if m := e.foundMemory(); m != nil {
		remembered = m.RecallFound(s.profile.ID, network, digest)
	}
	resolvers := discover.Without(discover.Merge(remembered, own), dt.Off)
	record := dt.RecordType()
	t.Auto, t.Record = record == config.RecordAuto, dnswire.RecordTXT
	if !t.Auto {
		t.Record, _ = dnswire.RecordByName(record)
	}
	if len(resolvers) == 0 {
		e.log.Warn("every resolver of the chain is left out", "chain", i)
	}
	if s.settings.Discovery.Enabled && !discover.Reaches(ctx, t, resolvers, reachTimeout) && ctx.Err() == nil {
		if found := e.search(ctx, s, i, t, append(slices.Clone(resolvers), dt.Off...), network, digest); len(found) > 0 {
			resolvers = discover.Merge(found, resolvers)
		}
	}
	out, err := discover.WithResolvers(c, resolvers)
	if err == nil {
		out, err = discover.WithRecord(out, record)
	}
	if err == nil && t.Auto {
		out, err = discover.WithRecordHints(out, e.recallRecords(s.profile.ID, network, digest))
	}
	if err == nil {
		out, err = discover.WithBans(out, e.recallBans(s.profile.ID, network, digest))
	}
	if err != nil {
		return c
	}
	return out
}

// search looks for resolvers that carry chain i's tunnel, among those of
// the lists the settings name, and remembers what it finds for this
// network, and the record type each carries the tunnel in.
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
	found := discover.Find(sctx, t, candidates, discover.Options{Settle: searchSettle, System: carrier.SystemSet(e.systemResolvers()),
		Progress: func(done, _ int, _ []scan.Result) { looked = done }})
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
	if t.Auto {
		e.rememberRecords(s.profile.ID, network, digest, discover.RecordHints(found))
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
// no endpoint gives, and keep what it holds from the next chain meanwhile;
// a device moved for the search is put back on MASQUE; and until the
// search may be made again on this network, the chain is given up as soon
// as its endpoint does not answer, without asking the API anything. Any
// other chain is returned as it is.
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
	rkey := s.profile.ID + "\x00" + network + "\x00" + key
	rec, fresh := e.searches.begin(rkey, e.searchEvery)
	for !fresh {
		got, ok := e.searches.take(ctx, rkey, rec)
		if ctx.Err() != nil {
			return c, foundWay{}, nil
		}
		switch {
		case !ok:
			rec, fresh = e.searches.begin(rkey, e.searchEvery)
			continue
		case got.found != nil:
			out, err := discover.WithWireGuard(c, got.found)
			if err != nil {
				return c, foundWay{}, nil
			}
			return out, foundWay{key: key, values: got.found}, nil
		case got.asIs:
			return c, foundWay{}, nil
		}
		e.log.Info("no WARP endpoint answered the handshake here a short while ago: not looking again yet", "chain", i, "again in", again(rec.at, e.searchEvery))
		return c, foundWay{}, errNoWireGuard
	}
	moved, apiErr := w.ToWireGuard(ctx)
	if apiErr != nil {
		// A device on MASQUE would answer no WireGuard handshake: what
		// the search finds then says nothing of WireGuard.
		e.log.Info("the API could not be asked whether the device is on WireGuard", "chain", i, "err", apiErr)
	} else if moved {
		e.log.Info("the device was on MASQUE and was brought back to WireGuard", "chain", i)
		if w.Answers(ctx, wireGuardProbeTimeout) {
			e.searches.abandon(rkey, rec)
			return c, foundWay{}, nil
		}
	}
	if ctx.Err() != nil {
		e.searches.abandon(rkey, rec)
		return c, foundWay{}, nil
	}
	e.log.Info("WARP's WireGuard endpoint does not answer from here: looking for one that does", "chain", i, "endpoint", w.Endpoint.String())
	sctx, cancel := context.WithTimeout(ctx, e.wireGuardSearchTimeout)
	defer cancel()
	found, ok := w.FindWireGuard(sctx, e.wireGuardCandidates(), wireGuardProbeTimeout)
	if ctx.Err() != nil {
		e.searches.abandon(rkey, rec)
		return c, foundWay{}, nil
	}
	if !ok {
		e.searches.end(rec, nil, false)
		if apiErr != nil {
			e.log.Warn("no WARP endpoint answered the handshake: WireGuard may be blocked here, or the device may be on MASQUE, which the API could not be asked", "chain", i)
		} else {
			e.log.Warn("no WARP endpoint answered the handshake: WireGuard may be blocked here", "chain", i)
		}
		if moved {
			e.backToMASQUE(ctx, s, i, w)
		}
		return c, foundWay{}, errNoWireGuard
	}
	e.searches.end(rec, found.Strings(), false)
	e.searches.take(ctx, rkey, rec) // handed to this attempt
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

// backToMASQUE puts the device of chain i, moved to WireGuard for a search
// that found nothing, back on the MASQUE key of the profile's chain over
// MASQUE, if it has one for the same device: so that the chain over MASQUE
// need not ask the API for it, where the API may not be reached.
func (e *Engine) backToMASQUE(ctx context.Context, s *session, i int, w discover.WireGuard) {
	for _, c := range s.profile.Chains {
		back, err := w.BackToMASQUE(ctx, c)
		if errors.Is(err, discover.ErrNotTheDevice) {
			continue
		}
		if err != nil {
			e.log.Info("the device could not be put back on MASQUE", "chain", i, "err", err)
		} else if back {
			e.log.Info("the device was put back on MASQUE", "chain", i)
		}
		return
	}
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
// for the purpose is presented. So the profile's other chains over MASQUE
// are searched for at the same time, ahead of their turn, until ahead
// ends. What answers is remembered once the chain has connected through
// it. When nothing answers, the chain is not built, and until it may be
// searched for again on this network, it is given up as soon as its
// endpoint does not answer. Any other chain is returned as it is.
func (e *Engine) masqueFor(ctx, ahead context.Context, s *session, i int, c config.Chain, network string) (config.Chain, foundWay, error) {
	m, err := discover.MASQUEOf(c)
	if err != nil {
		return c, foundWay{}, nil
	}
	key := "mq " + s.profile.Chains[i].Digest()
	c, m = e.recallMASQUE(s.profile.ID, network, key, c, m)
	if !s.settings.Discovery.Enabled || ctx.Err() != nil {
		return c, foundWay{}, nil
	}
	over := "HTTP/3"
	if m.H2 {
		over = "HTTP/2"
	}
	rkey := s.profile.ID + "\x00" + network + "\x00" + key
	rec, fresh := e.searches.begin(rkey, e.searchEvery)
	for !fresh {
		// Searched for a short while ago, or being searched for ahead
		// of its turn.
		e.log.Debug("waiting for the search made for the chain", "chain", i)
		got, ok := e.searches.take(ctx, rkey, rec)
		if ctx.Err() != nil {
			return c, foundWay{}, nil
		}
		switch {
		case !ok:
			rec, fresh = e.searches.begin(rkey, e.searchEvery)
			continue
		case got.asIs:
			return c, foundWay{}, nil
		case got.found != nil:
			out, err := discover.WithMASQUE(c, got.found)
			if err != nil {
				return c, foundWay{}, nil
			}
			e.log.Info("trying the way to WARP over MASQUE that was found", "chain", i, "over", over)
			return out, foundWay{key: key, values: got.found}, nil
		}
		if m.Answers(ctx, masqueProbeTimeout) || ctx.Err() != nil {
			return c, foundWay{}, nil
		}
		e.log.Info("no way to WARP over MASQUE was found here a short while ago: not looking again yet", "chain", i, "over", over, "again in", again(rec.at, e.searchEvery))
		return c, foundWay{}, errNoMASQUE
	}
	if m.Answers(ctx, masqueProbeTimeout) || ctx.Err() != nil {
		e.searches.abandon(rkey, rec)
		return c, foundWay{}, nil
	}
	e.searchAhead(ahead, s, i, network)
	e.log.Info("WARP's MASQUE endpoint does not answer from here: looking for a way that does", "chain", i, "over", over, "endpoint", m.Way.Endpoint.String())
	sctx, cancel := context.WithTimeout(ctx, e.masqueSearchTimeout)
	defer cancel()
	found, ok := m.FindMASQUE(sctx, e.masqueCandidates(m.H2), masqueProbeTimeout)
	if ctx.Err() != nil {
		e.searches.abandon(rkey, rec)
		return c, foundWay{}, nil
	}
	if !ok {
		e.searches.end(rec, nil, false)
		e.log.Warn("no WARP endpoint answered over MASQUE, in any way tried: it may be blocked here", "chain", i, "over", over)
		return c, foundWay{}, errNoMASQUE
	}
	e.searches.end(rec, found.Strings(m.H2), false)
	e.searches.take(ctx, rkey, rec) // handed to this attempt
	e.log.Info("found a way to WARP over MASQUE", "chain", i, "over", over, "endpoint", found.Endpoint.String(), "how", found.Describe(m.H2), "rtt", found.RTT.Round(time.Millisecond).String())
	out, err := discover.WithMASQUE(c, found.Strings(m.H2))
	if err != nil {
		return c, foundWay{}, nil
	}
	return out, foundWay{key: key, values: found.Strings(m.H2)}, nil
}

// recallMASQUE returns chain c of a profile, whose MASQUE is m, with the
// way found for it on this network, if one was.
func (e *Engine) recallMASQUE(profile, network, key string, c config.Chain, m discover.MASQUE) (config.Chain, discover.MASQUE) {
	if mem := e.foundMemory(); mem != nil {
		if found := mem.RecallFound(profile, network, key); len(found) > 0 {
			if out, err := discover.WithMASQUE(c, found); err == nil {
				if again, err := discover.MASQUEOf(out); err == nil {
					return out, again
				}
			}
		}
	}
	return c, m
}

// searchAhead searches, until ahead ends, for the profile's chains over
// MASQUE other than chain i that have not been searched for on this network
// a short while ago, so that their search is over, or under way, when
// their turn comes: one that answers as it is is noted as such.
func (e *Engine) searchAhead(ahead context.Context, s *session, i int, network string) {
	for j, c := range s.profile.Chains {
		if j == i || c.Off {
			continue
		}
		m, err := discover.MASQUEOf(c)
		if err != nil {
			continue
		}
		key := "mq " + c.Digest()
		c, m = e.recallMASQUE(s.profile.ID, network, key, c, m)
		rkey := s.profile.ID + "\x00" + network + "\x00" + key
		rec, fresh := e.searches.begin(rkey, e.searchEvery)
		if !fresh {
			continue
		}
		s.work.Add(1)
		go func() {
			defer s.work.Done()
			if m.Answers(ahead, masqueProbeTimeout) {
				e.searches.end(rec, nil, true)
				return
			}
			if ahead.Err() != nil {
				e.searches.abandon(rkey, rec)
				return
			}
			over := "HTTP/3"
			if m.H2 {
				over = "HTTP/2"
			}
			e.log.Info("looking at the same time for a way for the chain over MASQUE that comes later", "chain", j, "over", over)
			sctx, cancel := context.WithTimeout(ahead, e.masqueSearchTimeout)
			defer cancel()
			found, ok := m.FindMASQUE(sctx, e.masqueCandidates(m.H2), masqueProbeTimeout)
			switch {
			case ahead.Err() != nil:
				e.searches.abandon(rkey, rec)
			case ok:
				e.log.Info("found a way to WARP over MASQUE for the chain that comes later", "chain", j, "over", over, "endpoint", found.Endpoint.String(), "how", found.Describe(m.H2), "rtt", found.RTT.Round(time.Millisecond).String())
				e.searches.end(rec, found.Strings(m.H2), false)
			default:
				e.log.Info("no way to WARP over MASQUE was found for the chain that comes later either", "chain", j, "over", over)
				e.searches.end(rec, nil, false)
			}
		}()
	}
}

// errNoMASQUE is why a WARP chain over MASQUE is not built when a search
// found no way to an endpoint.
var errNoMASQUE = errors.New("no WARP endpoint answers over MASQUE from here, in any way tried")
