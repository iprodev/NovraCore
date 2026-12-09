// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
)

// Update is one thing the engine tells its subscribers: a change of state,
// or a line of its log.
type Update struct {
	// Status is set for a change of state, and while the engine connects
	// for a change of the chains being tried.
	Status *Status `json:"status,omitempty"`
	// Log is set for a log record: an object with time, level and msg,
	// and whatever else the record carries.
	Log json.RawMessage `json:"log,omitempty"`
	// Scan is set for how a search for resolvers goes (Engine.Scan).
	Scan *ScanUpdate `json:"scan,omitempty"`
}

// maxBacklog is how many updates wait for a subscriber that is slow. Log
// records that find the backlog full are dropped; changes of state are
// kept, since a subscriber is there to know the state.
const maxBacklog = 512

// Subscription is a stream of updates.
type Subscription struct {
	// C delivers the updates, in order. It is closed after Cancel.
	C <-chan Update

	hub     *hub
	mu      sync.Mutex
	wake    chan struct{}
	backlog []Update
	done    chan struct{}
	once    sync.Once
}

// Cancel ends the subscription.
func (s *Subscription) Cancel() {
	s.once.Do(func() {
		s.hub.remove(s)
		close(s.done)
	})
}

func (s *Subscription) push(u Update) {
	s.mu.Lock()
	if u.Log != nil && len(s.backlog) >= maxBacklog {
		s.mu.Unlock()
		return
	}
	s.backlog = append(s.backlog, u)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// pump hands the backlog to the subscriber at the subscriber's pace.
func (s *Subscription) pump(out chan<- Update) {
	defer close(out)
	for {
		s.mu.Lock()
		batch := s.backlog
		s.backlog = nil
		s.mu.Unlock()
		for _, u := range batch {
			select {
			case out <- u:
			case <-s.done:
				return
			}
		}
		if len(batch) > 0 {
			continue
		}
		select {
		case <-s.wake:
		case <-s.done:
			return
		}
	}
}

// hub hands updates to whoever subscribed. Publishing never waits for a
// subscriber.
type hub struct {
	mu   sync.Mutex
	subs map[*Subscription]struct{}
}

func newHub() *hub {
	return &hub{subs: map[*Subscription]struct{}{}}
}

func (h *hub) subscribe() *Subscription {
	out := make(chan Update)
	s := &Subscription{C: out, hub: h, wake: make(chan struct{}, 1), done: make(chan struct{})}
	h.mu.Lock()
	h.subs[s] = struct{}{}
	h.mu.Unlock()
	go s.pump(out)
	return s
}

func (h *hub) remove(s *Subscription) {
	h.mu.Lock()
	delete(h.subs, s)
	h.mu.Unlock()
}

func (h *hub) publish(u Update) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for s := range h.subs {
		s.push(u)
	}
}

func (h *hub) publishState(status Status) {
	h.publish(Update{Status: &status})
}

// handler returns a log handler that publishes every record of level info
// and above as an update.
func (h *hub) handler() slog.Handler {
	return slog.NewJSONHandler(logWriter{h}, &slog.HandlerOptions{Level: slog.LevelInfo})
}

// logWriter turns what the JSON handler writes, one record at a time, into
// updates.
type logWriter struct{ hub *hub }

func (w logWriter) Write(p []byte) (int, error) {
	w.hub.publish(Update{Log: append(json.RawMessage(nil), bytes.TrimSpace(p)...)})
	return len(p), nil
}

// tee is a log handler that hands every record to two handlers.
type tee struct{ a, b slog.Handler }

func (t tee) Enabled(ctx context.Context, level slog.Level) bool {
	return t.a.Enabled(ctx, level) || t.b.Enabled(ctx, level)
}

func (t tee) Handle(ctx context.Context, r slog.Record) error {
	var err error
	if t.a.Enabled(ctx, r.Level) {
		err = t.a.Handle(ctx, r.Clone())
	}
	if t.b.Enabled(ctx, r.Level) {
		if e := t.b.Handle(ctx, r.Clone()); err == nil {
			err = e
		}
	}
	return err
}

func (t tee) WithAttrs(attrs []slog.Attr) slog.Handler {
	return tee{t.a.WithAttrs(attrs), t.b.WithAttrs(attrs)}
}

func (t tee) WithGroup(name string) slog.Handler {
	return tee{t.a.WithGroup(name), t.b.WithGroup(name)}
}
