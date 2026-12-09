// SPDX-License-Identifier: AGPL-3.0-or-later

// Package deadline provides resettable deadlines for connections built on
// channels, with the semantics of net.Conn deadlines: setting a new deadline
// while a read is blocked takes effect at once.
package deadline

import (
	"sync"
	"time"
)

// Deadline is a resettable deadline. Done returns a channel that is closed
// once the deadline has passed. The zero value is not usable; call New.
type Deadline struct {
	mu     sync.Mutex
	timer  *time.Timer
	ch     chan struct{}
	closed bool
}

// New returns a disarmed deadline.
func New() *Deadline {
	return &Deadline{ch: make(chan struct{})}
}

// Set arms the deadline; the zero time disarms it.
func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.timer != nil && !d.timer.Stop() {
		// The timer fired; its function closes (or has closed) the
		// channel it captured, so that channel must be replaced.
		d.closed = true
	}
	d.timer = nil
	if d.closed {
		d.ch = make(chan struct{})
		d.closed = false
	}
	if t.IsZero() {
		return
	}
	if dur := time.Until(t); dur > 0 {
		ch := d.ch
		d.timer = time.AfterFunc(dur, func() { close(ch) })
		return
	}
	close(d.ch)
	d.closed = true
}

// Done returns a channel that is closed when the deadline passes.
func (d *Deadline) Done() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ch
}
