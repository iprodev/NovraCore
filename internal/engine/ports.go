// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
)

// How many packets each of a server's ports lets through before the network
// stops it (udpway.Limits) is learned by network, by all the QUIC ways there
// together, and kept between runs, so that a way made again, or by the next
// run, is not stopped once more to learn it. On a network that has no name,
// which the next such network may not be, it is kept for this run alone.
const (
	// portsName is what it is kept under between runs.
	portsName = "ports"
	// portsNetworks is how many networks it is known of at a time.
	portsNetworks = 16
)

type portLimits struct {
	mu   sync.Mutex
	nets map[string]*udpway.Limits
	// kept is what the last run left, of networks this one has not been on.
	kept   map[string]udpway.Learned
	loaded bool
}

// limitsHere is what was learned on the network the device is on
// (transport.Env.PortLimits).
func (e *Engine) limitsHere() *udpway.Limits {
	network := e.networkNow()
	p := &e.ports
	p.mu.Lock()
	defer p.mu.Unlock()
	e.portsLocked()
	l := p.nets[network]
	if l == nil {
		if len(p.nets) >= portsNetworks {
			p.nets = nil
		}
		if p.nets == nil {
			p.nets = map[string]*udpway.Limits{}
		}
		l = udpway.NewLimits(p.kept[network], e.log, e.keepPorts)
		delete(p.kept, network)
		p.nets[network] = l
	}
	return l
}

// portsLocked reads what the last run kept, the first time. Under
// e.ports.mu.
func (e *Engine) portsLocked() {
	p := &e.ports
	if p.loaded {
		return
	}
	p.loaded = true
	if m, ok := e.cfg.Memory.(KeptMemory); ok {
		if raw := m.Kept(portsName); len(raw) > 0 && json.Unmarshal(raw, &p.kept) != nil {
			p.kept = nil
		}
	}
}

// keepPorts writes what was learned to the memory.
func (e *Engine) keepPorts() {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	now := time.Now()
	all := map[string]udpway.Learned{}
	p := &e.ports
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
		err = m.Keep(portsName, raw)
	}
	if err != nil {
		e.log.Debug("how much the network lets the server's ports through could not be kept", "err", err)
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
