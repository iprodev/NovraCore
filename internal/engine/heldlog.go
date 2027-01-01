// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/phase"
)

// On a silent network one round of connecting comes to what the one before came to, and
// there is one a minute or more. So where nobody answered in the round before, the log has
// the lines of a try only once somebody answers it, with the times they are of; and where
// nobody does they are left out, and the round has one line for all such tries (sortOut).

// unmetEvery is how often the log says at the most what programs ask for while there is no
// connection, and how long it waits for more of what it says together.
const unmetEvery = 10 * time.Second

const (
	// heldMost is how many lines of a try are kept so, and heldLook how often it is looked
	// at whether somebody answered it.
	heldMost = 256
	heldLook = 500 * time.Millisecond
)

// heldLog are the lines of a try that are not in the log yet.
type heldLog struct {
	mu    sync.Mutex
	on    bool
	lines []func()
}

// heldBack is log, whose lines are kept until they are let on.
func heldBack(log *slog.Logger) (*slog.Logger, *heldLog) {
	h := &heldLog{}
	return slog.New(heldHandler{log.Handler(), h}), h
}

// letOn has the log have them, and those that follow at once.
func (h *heldLog) letOn() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, line := range h.lines {
		line()
	}
	h.on, h.lines = true, nil
}

// onceAnswered is letOn as soon as somebody answers the try that gets through steps, until ctx
// ends with it.
func (h *heldLog) onceAnswered(ctx context.Context, steps *phase.Phases) {
	for {
		select {
		case <-time.After(heldLook):
			if steps.Answered() != phase.Nobody {
				h.letOn()
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

type heldHandler struct {
	slog.Handler
	held *heldLog
}

func (h heldHandler) Handle(ctx context.Context, r slog.Record) error {
	h.held.mu.Lock()
	defer h.held.mu.Unlock()
	if h.held.on {
		return h.Handler.Handle(ctx, r)
	}
	if len(h.held.lines) < heldMost {
		ctx, r := context.WithoutCancel(ctx), r.Clone()
		h.held.lines = append(h.held.lines, func() { h.Handler.Handle(ctx, r) })
	}
	return nil
}

func (h heldHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return heldHandler{h.Handler.WithAttrs(attrs), h.held}
}

func (h heldHandler) WithGroup(name string) slog.Handler {
	return heldHandler{h.Handler.WithGroup(name), h.held}
}
