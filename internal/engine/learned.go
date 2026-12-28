// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"maps"
	"slices"
	"sync"
	"time"
)

const (
	// learnedNetworks is of how many networks something is known at a time.
	learnedNetworks = 16
)

// waysKept is of how many ways of a network something is kept, those learned of last.
const waysKept = 48

// learnedBy is what was learned of one thing on each network, and kept between runs, so
// that a way made again, or by the next run, does not learn it once more. On a network that
// has no name, which the next such network may not be, it is kept for this run alone. L
// learns it, and K is what is kept of that.
type learnedBy[L interface{ Learned() K }, K interface{ Stale(now time.Time) bool }] struct {
	// name is what it is kept under, and begin makes one from what was kept, keep to be
	// called each time something is learned.
	name  string
	begin func(network string, kept K, keep func()) L

	mu   sync.Mutex
	nets map[string]L
	// kept is what the last run left, of networks this one has not been on.
	kept   map[string]K
	loaded bool
}

// here is what is learned on network.
func (p *learnedBy[L, K]) here(e *Engine, network string) L {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.loadLocked(e)
	if l, ok := p.nets[network]; ok {
		return l
	}
	if p.nets == nil || len(p.nets) >= learnedNetworks {
		p.nets = map[string]L{}
	}
	l := p.begin(network, p.kept[network], func() { p.keep(e) })
	delete(p.kept, network)
	p.nets[network] = l
	return l
}

// loadLocked reads what the last run kept, the first time. Under p.mu.
func (p *learnedBy[L, K]) loadLocked(e *Engine) {
	if p.loaded {
		return
	}
	p.loaded = true
	if m, ok := e.cfg.Memory.(KeptMemory); ok {
		if raw := m.Kept(p.name); len(raw) > 0 && json.Unmarshal(raw, &p.kept) != nil {
			p.kept = nil
		}
	}
}

// keep writes what was learned to the memory.
func (p *learnedBy[L, K]) keep(e *Engine) {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	now := time.Now()
	all := map[string]K{}
	p.mu.Lock()
	for network, l := range p.kept {
		all[network] = l
	}
	for network, l := range p.nets {
		all[network] = l.Learned()
	}
	p.mu.Unlock()
	for network, l := range all {
		if network == "" || l.Stale(now) {
			delete(all, network)
		}
	}
	raw, err := json.Marshal(all)
	if err == nil {
		err = m.Keep(p.name, raw)
	}
	if err != nil {
		e.log.Debug("what was learned of the network could not be kept", "of", p.name, "err", err)
	}
}

// waysThere is what was learned on one network of each way by itself, by its chain's digest.
type waysThere[L interface{ Learned() K }, K interface {
	Stale(now time.Time) bool
	Last() time.Time
}] struct {
	keep func()

	mu   sync.Mutex
	ways map[string]L
	kept keptWays[K] // what the last run left, of ways this one has not asked of
}

// keptWays is what is kept of it.
type keptWays[K interface {
	Stale(now time.Time) bool
	Last() time.Time
}] map[string]K

func (k keptWays[K]) Stale(now time.Time) bool {
	for _, l := range k {
		if !l.Stale(now) {
			return false
		}
	}
	return true
}

// ofLocked is what is learned of way, which begin makes from what was kept; fresh, that it
// was made now. Under w.mu.
func (w *waysThere[L, K]) ofLocked(way string, begin func(kept K, keep func()) L) (l L, fresh bool) {
	if l, ok := w.ways[way]; ok {
		return l, false
	}
	if w.ways == nil {
		w.ways = map[string]L{}
	}
	l = begin(w.kept[way], w.keep)
	delete(w.kept, way)
	w.ways[way] = l
	return l, true
}

// Learned is what is kept of it: of the last waysKept ways.
func (w *waysThere[L, K]) Learned() keptWays[K] {
	now := time.Now()
	w.mu.Lock()
	all := maps.Clone(w.kept)
	if all == nil {
		all = keptWays[K]{}
	}
	ways := maps.Clone(w.ways)
	w.mu.Unlock()
	for way, l := range ways {
		all[way] = l.Learned()
	}
	maps.DeleteFunc(all, func(_ string, l K) bool { return l.Stale(now) })
	if len(all) > waysKept {
		last := slices.SortedFunc(maps.Keys(all), func(a, b string) int { return all[b].Last().Compare(all[a].Last()) })
		for _, way := range last[waysKept:] {
			delete(all, way)
		}
	}
	return all
}

// keptOf is what was kept under name of network, by a release that had one for all ways.
func keptOf[K any](e *Engine, name, network string) (out K) {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok || network == "" {
		return out
	}
	var all map[string]json.RawMessage
	if raw := m.Kept(name); len(raw) > 0 && json.Unmarshal(raw, &all) == nil && len(all[network]) > 0 {
		var kept K
		if json.Unmarshal(all[network], &kept) == nil {
			return kept
		}
	}
	return out
}
