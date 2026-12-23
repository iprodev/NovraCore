// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import "context"

// Gate lets one thing through at a time: the connections made on trial,
// beside ways that went silent, to tell a way the network stopped from a
// line that stalls (Env.Trial). A stage makes one over its own way, the
// engine one of another kind; two at once would only double what a stalled
// line is asked. A nil Gate is always open.
type Gate struct{ in chan struct{} }

// NewGate returns a Gate that is free.
func NewGate() *Gate { return &Gate{in: make(chan struct{}, 1)} }

// Enter waits until the gate is free, and takes it; false if ctx ended
// first.
func (g *Gate) Enter(ctx context.Context) bool {
	if g == nil {
		return ctx.Err() == nil
	}
	select {
	case g.in <- struct{}{}:
		return true
	default:
	}
	select {
	case g.in <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

// Try takes the gate if it is free now.
func (g *Gate) Try() bool {
	if g == nil {
		return true
	}
	select {
	case g.in <- struct{}{}:
		return true
	default:
		return false
	}
}

// Leave frees the gate.
func (g *Gate) Leave() {
	if g != nil {
		<-g.in
	}
}
