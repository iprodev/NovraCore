// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"io"
	"sync"
	"time"
)

// Keeper holds what a stage leaves behind when its chain is closed, for
// a stage of the chain that takes over: a session to a server, parked
// while the way that carried it is replaced by another. The engine keeps
// one for as long as it is connected, and closes what is left in it when
// it stops. A nil Keeper keeps nothing.
type Keeper struct {
	mu     sync.Mutex
	parked map[string]*parked
	closed bool
}

type parked struct {
	v     io.Closer
	timer *time.Timer
}

// NewKeeper returns an empty keeper.
func NewKeeper() *Keeper { return &Keeper{parked: map[string]*parked{}} }

// Park keeps v under key for at most ttl, after which it is closed if no
// one took it. Something already parked under key is closed: what is
// parked is what the latest chain left. On a closed or nil keeper, v is
// closed at once.
func (k *Keeper) Park(key string, v io.Closer, ttl time.Duration) {
	if k == nil {
		v.Close()
		return
	}
	k.mu.Lock()
	if k.closed {
		k.mu.Unlock()
		v.Close()
		return
	}
	old := k.parked[key]
	p := &parked{v: v}
	p.timer = time.AfterFunc(ttl, func() {
		k.mu.Lock()
		mine := k.parked[key] == p
		if mine {
			delete(k.parked, key)
		}
		k.mu.Unlock()
		if mine {
			v.Close()
		}
	})
	k.parked[key] = p
	k.mu.Unlock()
	if old != nil {
		old.timer.Stop()
		old.v.Close()
	}
}

// Take returns what is parked under key, and keeps it no longer; nil if
// nothing is.
func (k *Keeper) Take(key string) io.Closer {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	p := k.parked[key]
	if p == nil {
		return nil
	}
	delete(k.parked, key)
	p.timer.Stop()
	return p.v
}

// Close closes everything parked, and whatever is parked later.
func (k *Keeper) Close() error {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	k.closed = true
	all := k.parked
	k.parked = nil
	k.mu.Unlock()
	for _, p := range all {
		p.timer.Stop()
		p.v.Close()
	}
	return nil
}

// Inheritor is implemented by stages that can take over what a stage like
// them left in the keeper. The engine calls Inherit on the stages of the
// chain it has chosen, before it carries anything over it; from then on
// the stage leaves its own behind when its chain is closed.
type Inheritor interface {
	Inherit(ctx context.Context)
}

// Troubler is implemented by stages that can tell, before anything is
// dialled through them, that the way below them was lost and could not
// be made again at once: a session waiting for its way to come back.
type Troubler interface {
	Trouble() <-chan struct{}
}
