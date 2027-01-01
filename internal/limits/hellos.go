// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"log/slog"
	"sync"
	"time"
)

// smallBelow: short connections begin with a smaller hello than a browser of today sends
// (carrier.Options.Small) where the network stops one after fewer packets than that. What it
// saves of them, four, is a good part of what is left for what one carries there.
const smallBelow = 60

// Hellos is whether the ways of one network may begin their short connections so. No filter
// is known to mind; but it is what a browser of some years ago sent. Where two in a row had
// no answer all begin as usual there, for a day. Those that were under way together are one: the
// line may have stood still for them all.
type Hellos struct {
	log *slog.Logger

	mu     sync.Mutex
	missed int       // how many in a row
	last   time.Time // when the last of them was known to have none
	until  time.Time // till when they begin as usual
}

const (
	hellosMissed = 2
	hellosFor    = 24 * time.Hour
)

// NewHellos returns the hellos of a network, on which they are as usual till then.
func NewHellos(until time.Time, log *slog.Logger) *Hellos {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Hellos{log: log, until: until}
}

// WithHellos has the short connections of l's way begin as h says. It is for before a way has
// l; it returns l.
func (l *Limits) WithHellos(h *Hellos) *Limits {
	l.hellos = h
	return l
}

// SmallHello reports whether the way's next short connection is to begin with a smaller
// hello, where the network stops one after so many packets.
func (l *Limits) SmallHello(packets int) bool {
	if l == nil || l.hellos == nil || packets <= 0 || packets >= smallBelow {
		return false
	}
	h := l.hellos
	h.mu.Lock()
	defer h.mu.Unlock()
	return !time.Now().Before(h.until)
}

// SmallHelloDid notes whether one that did, begun at began, had an answer to it.
func (l *Limits) SmallHelloDid(began time.Time, answered bool) {
	if l == nil || l.hellos == nil {
		return
	}
	h, now := l.hellos, time.Now()
	h.mu.Lock()
	switch {
	case answered:
		h.missed = 0
	case began.After(h.last):
		h.missed, h.last = h.missed+1, now
	}
	usual := h.missed >= hellosMissed && !now.Before(h.until)
	if usual {
		h.missed, h.until = 0, now.Add(hellosFor)
		h.log.Info("the smaller hello of short connections has no answer: they begin with the usual one", "for", hellosFor.String())
	}
	until := h.until
	h.mu.Unlock()
	if usual {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.usual, l.at = until, now
		l.keepLocked()
	}
}
