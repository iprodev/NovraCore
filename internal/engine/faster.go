// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/redact"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp/places"
)

// ErrNoFaster is returned by Faster for a connection whose chain is not
// WARP over MASQUE straight over the network: the one kind it can look for
// another way for.
var ErrNoFaster = errors.New("engine: a faster way is looked for only for WARP over MASQUE straight over the network")

const (
	// fasterTimeout bounds what Faster measures.
	fasterTimeout = 30 * time.Second
	// A way is faster when it takes at most fasterShare of the time the
	// way in use takes, and fasterMargin less: anything closer is a
	// difference of chance.
	fasterShare  = 0.8
	fasterMargin = 20 * time.Millisecond
)

// FasterResult is what Faster found.
type FasterResult struct {
	// Chain is the index of the profile's chain that is connected.
	Chain int `json:"chain"`
	// Way is how the chain reached WARP's endpoint, and WayMS how long
	// that took to present the endpoint's key; zero if it did not
	// answer.
	Way   string `json:"way"`
	WayMS int64  `json:"way_ms"`
	// Fastest is the fastest other way that answered, and FastestMS how
	// long it took; empty when none did.
	Fastest   string `json:"fastest,omitempty"`
	FastestMS int64  `json:"fastest_ms,omitempty"`
	// Tried and Answered count the other ways.
	Tried    int `json:"tried"`
	Answered int `json:"answered"`
	// Moved is whether the connection moved to Fastest: it is faster by
	// enough, and the chain carried traffic through it. Error is why a
	// way that is faster was not moved to.
	Moved bool   `json:"moved"`
	Error string `json:"error,omitempty"`
}

// lookReply is what the run loop tells of the connection.
type lookReply struct {
	gen      uint64
	index    int
	since    time.Time // when the chain in use took over
	profile  config.Profile
	settings config.Settings
	warp     *warpUse // the way to WARP it is on, if any
	err      error
}

// swapCommand gives the run loop a chain to put in the place of the one
// that is connected: the same chain of the profile, built another way. The
// run loop owns it from then on.
type swapCommand struct {
	gen   uint64
	index int
	chain *chain.Chain
	// to is the chain's place in the profile when it is another way of it
	// (several ways at once), with why; for a faster way to WARP, zero.
	to  int
	why string
	// warp is the way to WARP it is on, if any.
	warp *warpUse
}

// Faster looks, while connected, for a faster way to WARP for the chain
// that is connected, when that is WARP over MASQUE straight over the
// network: it measures how long the way in use takes to have the endpoint
// present its key, and how long others take (other endpoints, and the same
// endpoint with the flow beginning otherwise). When one is faster
// by enough, the chain is built through it; once that carries as much as a way
// has to (prove.go), it
// takes the place of the chain in use, and the way is remembered for the
// network. What was open through the tunnel is closed then, as when the
// connection is made again. An endpoint keeps one session for a key, so
// the chain in use stops carrying traffic as the other is built: if that
// one fails, the connection is made again the usual way.
func (e *Engine) Faster(ctx context.Context) (FasterResult, error) {
	if !e.busy.CompareAndSwap(false, true) {
		return FasterResult{}, ErrBusy
	}
	defer e.busy.Store(false)
	look := make(chan lookReply, 1)
	if err := e.send(ctx, command{look: look}); err != nil {
		return FasterResult{}, err
	}
	at := <-look
	if at.err != nil {
		return FasterResult{}, at.err
	}
	if at.warp == nil || at.warp.w.Kind == places.WireGuard {
		return FasterResult{}, ErrNoFaster
	}
	c := discover.WithMASQUEPins(at.profile.Chains[at.index], e.recallPins(at.profile.ID))
	w, err := discover.WARPOf(c)
	if err != nil {
		return FasterResult{}, ErrNoFaster
	}
	inUse, network := at.warp.way, at.warp.network

	r := FasterResult{Chain: at.index, Way: describe(inUse)}
	e.log.Info("measuring the way in use to WARP's MASQUE endpoint, and others", "chain", at.index, "over", over(w.Kind), "endpoint", inUse.Endpoint.String(), "how", redact.Shown(inUse.Hello.String()))
	now := e.WARPNow()
	list := now.Of(w.Kind)
	var others []discover.Way
	for _, hello := range w.Hellos(now.Names) {
		if !hello.Same(inUse.Hello) {
			others = append(others, discover.Way{Endpoint: inUse.Endpoint, Hello: hello})
		}
	}
	for _, endpoint := range list.Endpoints(max(warpAsks, len(list.Ports)), sockmark.HasIPv6(ctx)) {
		if endpoint != inUse.Endpoint {
			others = append(others, discover.Way{Endpoint: endpoint, Hello: inUse.Hello})
		}
	}
	mctx, cancel := context.WithTimeout(ctx, fasterTimeout)
	measured := w.Measure(mctx, inUse, others, warpPatience)
	cancel()
	if ctx.Err() != nil {
		return FasterResult{}, ctx.Err()
	}
	own := measured.Own.RTT
	r.WayMS, r.Tried, r.Answered = own.Milliseconds(), measured.Tried, measured.Answered
	if measured.Found {
		r.Fastest, r.FastestMS = describe(measured.Fastest), measured.Fastest.RTT.Milliseconds()
	}
	attrs := []any{"chain", at.index, "rtt", own.Round(time.Millisecond).String(), "tried", r.Tried, "answered", r.Answered}
	if measured.Found {
		attrs = append(attrs, "fastest", measured.Fastest.Endpoint.String(), "how", redact.Shown(measured.Fastest.Hello.String()), "fastest rtt", measured.Fastest.RTT.Round(time.Millisecond).String())
	}
	if !measured.Found || own > 0 && (float64(measured.Fastest.RTT) > fasterShare*float64(own) || own-measured.Fastest.RTT < fasterMargin) {
		e.log.Info("no way is faster than the one in use", attrs...)
		return r, nil
	}
	e.log.Info("a faster way to WARP's MASQUE endpoint answered: building the chain through it", attrs...)

	next, err := w.With(c, measured.Fastest)
	if err != nil {
		return FasterResult{}, err
	}
	next = discover.WithMASQUEConnections(next, at.settings.Experimental.MASQUEConnections)
	use := warpUse{network, w, measured.Fastest}
	env, taken := e.envWARP(e.envAlone(next), use)
	ch, err := e.buildAlone(ctx, next, env, at.settings.Health.Targets)
	if err != nil {
		if ctx.Err() != nil {
			return FasterResult{}, ctx.Err()
		}
		// The chain in use lost its session to this one's attempt:
		// it is looked at now, and made again if it carries nothing.
		e.Check()
		r.Error = err.Error()
		e.log.Warn("the chain could not be built the faster way: kept the way in use", "chain", at.index, "err", err)
		return r, nil
	}
	e.warpWorked(network, w, measured.Fastest)
	taken()
	if err := e.swap(swapCommand{gen: at.gen, index: at.index, chain: ch, warp: &use}); err != nil {
		return FasterResult{}, err
	}
	r.Moved = true
	return r, nil
}

// buildAlone builds a chain with env, once no race of chains is under way, and has
// it carry more than its first packets; a race started meanwhile waits for it.
func (e *Engine) buildAlone(ctx context.Context, c config.Chain, env transport.Env, targets []string) (*chain.Chain, error) {
	e.raceMu.Lock()
	before, mine := e.raced, make(chan struct{})
	e.raced = mine
	e.raceMu.Unlock()
	defer close(mine)
	if before != nil {
		select {
		case <-before:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	bctx, cancel := context.WithTimeout(ctx, buildTimeout)
	ch, err := chain.Build(bctx, e.cfg.Registry, env, c)
	cancel()
	if err != nil {
		return nil, err
	}
	if _, err := e.probeAndProve(ctx, ch, targets, nil); err != nil {
		ch.Close()
		return nil, err
	}
	return ch, nil
}

// swap hands the run loop a chain for the place of the one connected. The
// run loop takes it, or closes it and says why not.
func (e *Engine) swap(sw swapCommand) error {
	c := command{swap: &sw, reply: make(chan error, 1)}
	select {
	case e.commands <- c:
	case <-e.stopped:
		sw.chain.Close()
		return ErrStopped
	}
	// A command the run loop took is answered.
	return <-c.reply
}
