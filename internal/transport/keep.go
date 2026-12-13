// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"io"
	"sync"
	"time"
)

// Keeper holds, for as long as the engine is connected, what the stages of
// its chains have together: the session several chains to the same server
// carry over their ways, and which outlives each of them. It closes what
// it holds when the engine stops. A nil Keeper holds nothing.
type Keeper struct {
	mu     sync.Mutex
	held   map[string]io.Closer
	closed bool
	paced  map[string]*pace
}

// pace is how many more connections to one server may be made at once.
type pace struct {
	tokens float64
	at     time.Time
}

// How many connections to one server may be made at once (PaceBurst), and
// how soon one more may be made after (PaceEvery): a device that knocks
// on one address over and over is one a censor sees.
var (
	PaceBurst = 12
	PaceEvery = 3 * time.Second
)

// NewKeeper returns an empty keeper.
func NewKeeper() *Keeper { return &Keeper{held: map[string]io.Closer{}} }

// Pace waits until another connection to the server key names may be
// made (PaceBurst, PaceEvery), and returns how long it waited; an error
// only if ctx ended first. A nil keeper never waits.
func (k *Keeper) Pace(ctx context.Context, key string) (time.Duration, error) {
	if k == nil {
		return 0, nil
	}
	k.mu.Lock()
	if k.paced == nil {
		k.paced = map[string]*pace{}
	}
	p := k.paced[key]
	now := time.Now()
	if p == nil {
		p = &pace{tokens: float64(PaceBurst), at: now}
		k.paced[key] = p
	}
	p.tokens = min(float64(PaceBurst), p.tokens+float64(now.Sub(p.at))/float64(PaceEvery))
	p.at = now
	p.tokens--
	var wait time.Duration
	if p.tokens < 0 {
		wait = time.Duration(-p.tokens * float64(PaceEvery))
	}
	k.mu.Unlock()
	if wait <= 0 {
		return 0, nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return wait, nil
	case <-ctx.Done():
		// The connection is not made: its turn is given back.
		k.mu.Lock()
		p.tokens++
		k.mu.Unlock()
		return 0, ctx.Err()
	}
}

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

// Timed is implemented by stages that know how soon their way to the
// server answers: RTT is the least round trip of late, 0 while not known.
type Timed interface {
	RTT() time.Duration
}

// Troubler is implemented by stages that can tell, before anything is
// dialled through them, that the way below them was lost and could not
// be made again at once: a session waiting for its way to come back.
type Troubler interface {
	Trouble() <-chan struct{}
}
