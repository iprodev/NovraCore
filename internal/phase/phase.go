// SPDX-License-Identifier: AGPL-3.0-or-later

// Package phase notes when each step of connecting a way was done: the
// server's name looked up, the connection made, the handshake (TLS, QUIC,
// SSH, DTLS, Noise) done, the way up. The engine puts a Phases in the
// context it connects a way with; the stages mark what they do as they do
// it; the report a client sends its server says, for each way it tried,
// how far it got and how soon, so that where the time goes, and where a
// way that fails stops, can be seen by network.
package phase

import (
	"context"
	"sync"
	"time"
)

// The steps, in the order a way goes through them; a way need not go
// through all (a name given as an address is not looked up, UDP makes no
// connection).
const (
	Name      = "name"
	Connect   = "connect"
	Handshake = "handshake"
	Up        = "up"
)

// Phases are the steps of connecting one way, each at the time it was
// first done, from the start.
type Phases struct {
	start time.Time
	mu    sync.Mutex
	at    map[string]time.Duration
}

// New starts the clock of a way's steps.
func New() *Phases { return &Phases{start: time.Now(), at: map[string]time.Duration{}} }

type key struct{}

// With is ctx carrying p.
func With(ctx context.Context, p *Phases) context.Context {
	return context.WithValue(ctx, key{}, p)
}

// Mark notes that step was done now, in the Phases ctx carries, if it was
// not before: a way that connects twice (lanes, a retry) is timed by its
// first.
func Mark(ctx context.Context, step string) {
	if ctx == nil {
		return
	}
	p, _ := ctx.Value(key{}).(*Phases)
	p.Mark(step)
}

// Mark notes that step was done now, if it was not before.
func (p *Phases) Mark(step string) {
	if p == nil {
		return
	}
	took := time.Since(p.start)
	p.mu.Lock()
	if _, done := p.at[step]; !done {
		p.at[step] = took
	}
	p.mu.Unlock()
}

// Milliseconds are the steps done and when, in milliseconds from the
// start (at least 1, so that a step done at once is not taken for one not
// done); nil if none.
func (p *Phases) Milliseconds() map[string]int {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.at) == 0 {
		return nil
	}
	out := make(map[string]int, len(p.at))
	for step, took := range p.at {
		out[step] = max(int(took.Milliseconds()), 1)
	}
	return out
}
