// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/scan"
)

// FoundMemory is where the engine keeps the resolvers a search found for a chain
// over DNS on a network, so that the chain starts from them there the next time.
// The store implements it; a Memory that does not, keeps none.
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
// that came to nothing, or it found nothing, the chain is given up at once.
type searches struct {
	mu   sync.Mutex
	last map[string]*searched
}

// searched is one search. What it found is set, under searches.mu, before
// done is closed.
type searched struct {
	at   time.Time
	done chan struct{}
	// ways are the ways to WARP found; nil when none was.
	ways []discover.Way
	// used is that what was found was handed to an attempt.
	used bool
	// abandoned is that the search was called off before it was over.
	abandoned bool
	// rationed is that only when it was made is kept (may), and that
	// asking to connect again does not forget it.
	rationed bool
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
		s.end(rec, nil)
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

// made returns the search made for key within every, if there is one.
func (s *searches) made(key string, every time.Duration) *searched {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec, ok := s.last[key]; ok && time.Since(rec.at) < every {
		return rec
	}
	return nil
}

// end says what a search found: ways, or nothing.
func (s *searches) end(rec *searched, ways []discover.Way) {
	s.mu.Lock()
	rec.ways = ways
	s.mu.Unlock()
	close(rec.done)
}

// abandon forgets a search that was called off: the next one for its chain is
// made afresh.
func (s *searches) abandon(key string, rec *searched) {
	s.mu.Lock()
	rec.abandoned = true
	if s.last[key] == rec {
		delete(s.last, key)
	}
	s.mu.Unlock()
	close(rec.done)
}

// forget forgets the search made for key: what it found carried, or nobody answered it.
func (s *searches) forget(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.last, key)
}

// over reports whether rec is over, and how many ways it found that are not used.
func (s *searches) over(rec *searched) (over bool, ways int) {
	select {
	case <-rec.done:
	default:
		return false, 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.used {
		return true, 0
	}
	return true, len(rec.ways)
}

// take returns what a search that is over found; nothing the second time.
func (s *searches) take(rec *searched) []discover.Way {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.used {
		return nil
	}
	rec.used = true
	return rec.ways
}

// forgetNothing forgets the searches for ways to WARP that came to nothing: when
// the user asks to connect again, they are made again.
func (s *searches) forgetNothing() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, rec := range s.last {
		select {
		case <-rec.done:
			if !rec.rationed && (rec.used || len(rec.ways) == 0) {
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
// found goes first; not where that server answers itself, which is asked
// beside them where the chain says where it is (itself.go). Any other chain
// is returned as it is.
func (e *Engine) resolversFor(ctx context.Context, s *session, i int, network string) config.Chain {
	whole := s.held().Chains[i]
	t, err := discover.TunnelOf(whole)
	if err != nil {
		return whole
	}
	if phase.Of(ctx) == nil {
		ctx = phase.With(ctx, phase.New()) // it tells whether anybody answers
	}
	t.System = carrier.SystemSet(e.systemResolvers())
	dt := s.settings.DNSTunnel
	digest := whole.Digest()
	c, its := discover.SplitItself(whole)
	own := discover.Merge(dt.Resolvers, t.Resolvers)
	if dt.Replaces() {
		own = dt.Resolvers
	}
	var remembered []string
	if m := e.foundMemory(); m != nil {
		remembered = m.RecallFound(s.held().ID, network, digest)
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
	if its.Addr.IsValid() {
		note := e.recallItself(s.held().ID, network, digest)
		its.Over, its.Fails = note.over, note.fails
		if until := note.until(); time.Now().Before(until) {
			its.Until = until
		}
	}
	if s.settings.Discovery.Enabled {
		var ok bool
		if ok, its = e.reached(ctx, s, whole, network, t, resolvers, its); !ok && ctx.Err() == nil {
			var found []string
			found, its = e.searchBeside(ctx, s, i, whole, t, append(slices.Clone(resolvers), dt.Off...), network, digest, its)
			resolvers = discover.Merge(found, resolvers)
		}
	}
	out, err := discover.WithResolvers(c, resolvers)
	if err == nil {
		out, err = discover.WithRecord(out, record)
	}
	if err == nil && t.Auto {
		out, err = discover.WithRecordHints(out, e.recallRecords(s.held().ID, network, digest))
	}
	if err == nil {
		out, err = discover.WithBans(out, e.recallBans(s.held().ID, network, digest))
	}
	if err == nil {
		out, err = discover.WithItself(out, its)
	}
	if err != nil {
		return whole
	}
	return out
}

// searchBeside is search; and where the server itself did not answer on the network lately,
// and was not asked now for that, it is asked beside it, nothing else reaching it: where it
// answers, the search is ended.
func (e *Engine) searchBeside(ctx context.Context, s *session, i int, c config.Chain, t discover.Tunnel, tried []string, network, digest string, its carrier.ItselfConfig) ([]string, carrier.ItselfConfig) {
	if !its.Addr.IsValid() || its.Until.IsZero() {
		return e.search(ctx, s, i, t, tried, network, digest), its
	}
	sctx, stop := context.WithCancel(ctx)
	defer stop()
	itself := make(chan itselfAnswer, 1)
	go func() {
		a := <-e.askItself(sctx, s, c, network, t, its)
		if a.open {
			stop()
		}
		itself <- a
	}()
	found := e.search(sctx, s, i, t, tried, network, digest)
	if len(found) > 0 {
		stop()
	}
	a := <-itself
	return found, a.its
}

// search looks for resolvers that carry chain i's tunnel, among those of
// the lists the settings name, and remembers what it finds for this
// network, and the record type each carries the tunnel in.
func (e *Engine) search(ctx context.Context, s *session, i int, t discover.Tunnel, tried []string, network, digest string) []string {
	key := s.held().ID + "\x00" + network + "\x00" + digest
	if !e.searches.may(key, e.searchEvery) {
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
	looked, began := 0, time.Now()
	found := discover.Find(sctx, t, candidates, discover.Options{Settle: searchSettle, System: t.System,
		Progress: func(done, _ int, _ []scan.Result) { looked = done }})
	if (ctx.Err() == nil || time.Since(began) >= reachTimeout) && phase.Of(ctx).Answered() == phase.Nobody {
		// Not one said anything, of whatever it was asked: the network is silent, and the
		// search says nothing of them. It is not counted, and made again with the next try.
		e.searches.forget(key)
		e.log.Info("not one resolver answered the search, whatever it was asked: it is not counted, and made again with the next try", "chain", i, "tried", looked)
		return nil
	}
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
		if err := m.RememberFound(s.held().ID, network, digest, resolvers); err != nil {
			e.log.Debug("the resolvers found could not be noted", "err", err)
		}
	}
	if t.Auto {
		e.rememberRecords(s.held().ID, network, digest, discover.RecordHints(found))
	}
	return resolvers
}
