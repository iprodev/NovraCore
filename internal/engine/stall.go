// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import "time"

// Whether anything comes through the connection (Status.Stalled): every way
// of the session has owed an answer for stallShown and had none, or what the
// applications ask through it gets none (asks.go). It is said until
// something is answered again: meanwhile another connection is made in the
// place of the way's, or another way beside it, and the user is not told
// that the connection is up. Over DNS answers take seconds: stallShownDNS.
var (
	stallLook     = 500 * time.Millisecond
	stallShown    = 3 * time.Second
	stallShownDNS = 8 * time.Second
)

// keepLooking looks whether anything comes through the connection, for as
// long as the session lasts.
func (e *Engine) keepLooking(s *session) {
	defer s.work.Done()
	defer e.setStalled(false)
	tick := time.NewTicker(knob(&stallLook))
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
		}
		e.setStalled(e.stalls(time.Now()))
	}
}

// stalls reports whether nothing comes through the chain in use now.
func (e *Engine) stalls(now time.Time) bool {
	ch := e.out.active()
	if ch == nil {
		return false
	}
	within := knob(&stallShown)
	if e.out.overDNS() {
		within = knob(&stallShownDNS)
	}
	if silenceOf(ch) >= within {
		return true
	}
	since, dead := e.out.asks.dead(now, e.out.received.Load())
	return dead && now.Sub(since) >= within
}

// setStalled puts in the status whether nothing comes through the
// connection.
func (e *Engine) setStalled(v bool) {
	e.mu.Lock()
	changed := e.status.Stalled != v
	e.status.Stalled = v
	e.mu.Unlock()
	if changed {
		e.publishStatus()
	}
}
