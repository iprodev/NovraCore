// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// The way that had the session as the user disconnected, answering and having brought
// something, is the one to begin with when the user connects again soon on the same network.
// What is known of it there otherwise may say that it fails: it did so a little ago, before it
// was answered, and one that failed often goes after the others however well it did since
// (fresh.go). It goes ahead of them for leftFor, whatever else is known of it, until a way
// connects there. What the user chose goes before it: a way to be tried first
// (ConnectOptions.First), or the order of the profile's ways. One that its server gives no
// more is none of these: it goes last, until one that the server gives now takes its place.
var leftFor = 10 * time.Minute

const (
	// leftBrought is how much it has to have brought.
	leftBrought = 64 << 10
	// leftSilent is how long an answer may be due on it: one that answers owes some all the
	// time.
	leftSilent = time.Second
	// leftName is what these are kept under between runs.
	leftName = "left-on"
)

// leftWay is the way the user left off on: its chain's digest, and when that was.
type leftWay struct {
	Chain string    `json:"chain"`
	At    time.Time `json:"at"`
}

// leftWays are those, by the network.
type leftWays struct {
	mu     sync.Mutex
	on     map[string]leftWay
	loaded bool
}

// loadLeftLocked reads what the last run kept, the first time, and forgets those of too long
// ago. Under left.mu.
func (e *Engine) loadLeftLocked(now time.Time) {
	l := &e.left
	if !l.loaded {
		l.loaded, l.on = true, map[string]leftWay{}
		if m, ok := e.cfg.Memory.(KeptMemory); ok {
			if raw := m.Kept(leftName); len(raw) > 0 {
				json.Unmarshal(raw, &l.on)
			}
		}
		if l.on == nil {
			l.on = map[string]leftWay{}
		}
	}
	for network, w := range l.on {
		if ago := now.Sub(w.At); ago < 0 || ago >= knob(&leftFor) {
			delete(l.on, network)
		}
	}
}

// setLeft notes the way the user left off on on network, or, where c is nil, that there is
// none any more.
func (e *Engine) setLeft(network string, c *config.Chain, now time.Time) {
	if network == "" {
		return // another one may be the next
	}
	l := &e.left
	l.mu.Lock()
	e.loadLeftLocked(now)
	_, had := l.on[network]
	if c != nil {
		l.on[network] = leftWay{c.Digest(), now}
	} else {
		delete(l.on, network)
	}
	raw, err := json.Marshal(l.on)
	l.mu.Unlock()
	if c == nil && !had {
		return
	}
	if m, ok := e.cfg.Memory.(KeptMemory); ok && err == nil {
		if err := m.Keep(leftName, raw); err != nil {
			e.log.Debug("the way left off on could not be noted", "err", err)
		}
	}
}

// leavesOff notes, the user disconnecting, the way that has session s, if it is one to begin
// with the next time.
func (e *Engine) leavesOff(s *session, now time.Time) {
	if s.chain == nil || s.index < 0 || s.index >= len(s.held().Chains) {
		return
	}
	c := s.held().Chains[s.index]
	own, ok := ownOf(s.chain)
	if !ok || c.OverDNS() || own.Silent >= leftSilent || !standing(s.chain) {
		return
	}
	if max(own.Received, e.out.received.Load()-s.receivedBefore) >= leftBrought {
		e.setLeft(e.netNow(), &c, now)
	}
}

// leftOffOn is, of tries, the chain of profile to begin with on network for that; -1, none.
func (e *Engine) leftOffOn(profile config.Profile, network string, tries []int, now time.Time) int {
	if m, ok := e.cfg.Memory.(OwnOrderMemory); ok && m.OwnOrder(profile.ID) {
		return -1
	}
	l := &e.left
	l.mu.Lock()
	defer l.mu.Unlock()
	e.loadLeftLocked(now)
	w, ok := l.on[network]
	if !ok {
		return -1
	}
	k := slices.IndexFunc(tries, func(i int) bool { return !profile.Chains[i].Old && profile.Chains[i].Digest() == w.Chain })
	if k < 0 {
		return -1
	}
	return tries[k]
}
