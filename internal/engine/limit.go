// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
)

// The cap on new connections to a server. A device that knocks on its
// server over and over is one a censor sees: every connection the engine
// makes to a Novra server's address, or to its front, is one of a bucket of
// capBurst, filled again by one every capEvery: connecting and connecting
// again, a way made again, a connection renewed, a way kept ready, a way
// moved to, a way tried beside silent ones, the ways checked and measured
// now and then, the ways pinged, and the last check of a search for a CDN's
// addresses. A way over DNS is outside it: it reaches its server through
// resolvers. Waiting for the cap is not a way failing.
var (
	capBurst = 6
	capEvery = 15 * time.Second
)

// limiter keeps the cap, by server.
type limiter struct {
	mu      sync.Mutex
	servers map[string]*bucket
}

// bucket is how many more connections to one server may be made at once.
type bucket struct {
	tokens float64
	at     time.Time
}

// wait waits until another connection to server may be made, and returns
// how long it waited; an error only if ctx ended first, its turn then given
// back. Waiting, if set, is called before a wait.
func (l *limiter) wait(ctx context.Context, server string, waiting func()) (time.Duration, error) {
	l.mu.Lock()
	if l.servers == nil {
		l.servers = map[string]*bucket{}
	}
	b := l.servers[server]
	now := time.Now()
	if b == nil {
		if len(l.servers) >= 64 {
			clear(l.servers)
		}
		b = &bucket{tokens: float64(capBurst), at: now}
		l.servers[server] = b
	}
	b.tokens = min(float64(capBurst), b.tokens+float64(now.Sub(b.at))/float64(capEvery))
	b.at = now
	b.tokens--
	var wait time.Duration
	if b.tokens < 0 {
		wait = time.Duration(-b.tokens * float64(capEvery))
	}
	l.mu.Unlock()
	if wait <= 0 {
		return 0, nil
	}
	if waiting != nil {
		waiting()
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return wait, nil
	case <-ctx.Done():
		l.mu.Lock()
		b.tokens++
		l.mu.Unlock()
		return 0, ctx.Err()
	}
}

// paceOf is what the stages of chain c wait for before each connection to
// its server (transport.Env.Pace), nil for a chain of no Novra server or
// over DNS; paid, the first was waited for before it was built (waitCap).
func (e *Engine) paceOf(c config.Chain, paid bool) func(context.Context) (time.Duration, error) {
	server := c.Peer()
	if server == "" || c.OverDNS() {
		return nil
	}
	var first atomic.Bool
	first.Store(paid)
	return func(ctx context.Context) (time.Duration, error) {
		if first.CompareAndSwap(true, false) {
			return 0, nil
		}
		return e.limit.wait(ctx, server, nil)
	}
}

// waitCap waits, before chain c is built, for its first connection under
// the cap, and says so if it waited; an error only if ctx ended first.
// Built after it, c's stages are given paceOf(c, true). In a race of
// chains, one that waits here does not hold up the next (chain.Waiting):
// the ways over DNS, outside the cap and last, would otherwise have their
// turn only once every other had waited.
func (e *Engine) waitCap(ctx context.Context, c config.Chain) error {
	server := c.Peer()
	if server == "" || c.OverDNS() {
		return nil
	}
	waited, err := e.limit.wait(ctx, server, func() { chain.Waiting(ctx) })
	if waited > 0 {
		e.log.Info("many connections to the server were made lately: a way waited before it was made", "chain", c.Stages(), "for", waited.Round(time.Second).String())
	}
	return err
}
