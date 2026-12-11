// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"io"
	"sync"
)

// Keeper holds, for as long as the engine is connected, what the stages of
// its chains have together: the session several chains to the same server
// carry over their ways, and which outlives each of them. It closes what
// it holds when the engine stops. A nil Keeper holds nothing.
type Keeper struct {
	mu     sync.Mutex
	held   map[string]io.Closer
	closed bool
}

// NewKeeper returns an empty keeper.
func NewKeeper() *Keeper { return &Keeper{held: map[string]io.Closer{}} }

// Get returns what is held under key, made by make if nothing is. On a
// closed keeper, what make makes is closed at once (and still returned).
func (k *Keeper) Get(key string, make func() io.Closer) io.Closer {
	k.mu.Lock()
	defer k.mu.Unlock()
	if v := k.held[key]; v != nil {
		return v
	}
	v := make()
	if k.closed {
		v.Close()
		return v
	}
	k.held[key] = v
	return v
}

// Close closes everything held, and whatever is made later.
func (k *Keeper) Close() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	k.closed = true
	all := k.held
	k.held = map[string]io.Closer{}
	k.mu.Unlock()
	for _, v := range all {
		v.Close()
	}
	return nil
}

// Inheritor is implemented by stages whose session outlives their chain.
// The engine calls Inherit on the stages of the chain it has chosen,
// before it carries anything over it: from then on, when the last chain
// that carries the session is closed, the session waits a while for the
// chain that takes over, instead of ending.
type Inheritor interface {
	Inherit(ctx context.Context)
}

// Standing is implemented by stages that carry a session other stages may
// carry too: Standing reports whether the stage's own way is up. A chain
// whose way is down while its session goes on over another's is replaced
// by that other.
type Standing interface {
	Standing() bool
	// Shares reports whether the stage's session is one other stages'
	// ways can carry too.
	Shares() bool
}

// Troubler is implemented by stages that can tell, before anything is
// dialled through them, that the way below them was lost and could not
// be made again at once: a session waiting for its way to come back.
type Troubler interface {
	Trouble() <-chan struct{}
}
