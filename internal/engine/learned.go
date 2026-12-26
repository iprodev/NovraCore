// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"sync"
	"time"
)

const (
	// learnedNetworks is of how many networks something is known at a time.
	learnedNetworks = 16
)

// learnedBy is what was learned of one thing on each network, by all the ways there
// that it is about together, and kept between runs, so that a way made again, or by
// the next run, does not learn it once more. On a network that has no name, which the
// next such network may not be, it is kept for this run alone. L learns it, and K is
// what is kept of that.
type learnedBy[L interface{ Learned() K }, K interface{ Stale(now time.Time) bool }] struct {
	// name is what it is kept under, and begin makes one from what was kept, keep to be
	// called each time something is learned.
	name  string
	begin func(kept K, keep func()) L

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
	l := p.begin(p.kept[network], func() { p.keep(e) })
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
