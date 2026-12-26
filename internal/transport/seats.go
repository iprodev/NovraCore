// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"math"
	"sync"
)

// Seats counts the device's connections over one way of a server's, those being made too: the
// server may let a device have only so many at once, and says so as each is made. All the
// stages that go over the way have the same. A nil Seats counts nothing, and bounds nothing.
type Seats struct {
	mu      sync.Mutex
	most    int // 0, any number
	taken   int
	changed chan struct{} // closed, and made anew, when either changes
}

// Allow notes that the server lets the device have most connections over the way; 0, any
// number.
func (s *Seats) Allow(most int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.most != most {
		s.most = most
		s.changedLocked()
	}
}

// Most is how many connections there may be; 0, any number.
func (s *Seats) Most() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.most
}

// Room is how many more there may be with spare left free, and changed is closed when that
// is another.
func (s *Seats) Room(spare int) (n int, changed <-chan struct{}) {
	if s == nil {
		return math.MaxInt, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed == nil {
		s.changed = make(chan struct{})
	}
	if s.most == 0 {
		return math.MaxInt, s.changed
	}
	return max(s.most-s.taken-spare, 0), s.changed
}

// Take counts one more, whether there is room for it or not.
func (s *Seats) Take() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.taken++
}

// TryTake counts one more, if there is room for it with spare left free, and reports whether
// there was.
func (s *Seats) TryTake(spare int) bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.most > 0 && s.taken+spare >= s.most {
		return false
	}
	s.taken++
	return true
}

// WaitTake is TryTake, waiting for room until ctx is done.
func (s *Seats) WaitTake(ctx context.Context, spare int) error {
	for {
		_, changed := s.Room(spare)
		if s.TryTake(spare) {
			return nil
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

// Leave counts one fewer: a connection is over.
func (s *Seats) Leave() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.taken--
	s.changedLocked()
}

func (s *Seats) changedLocked() {
	if s.changed != nil {
		close(s.changed)
		s.changed = nil
	}
}
