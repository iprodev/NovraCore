// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"log/slog"
	"sync"

	"github.com/iprodev/novracore/internal/config"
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
	// CDNScan tells how a search of a CDN goes (ScanCDN).
	CDNScan *CDNScanUpdate `json:"cdn_scan,omitempty"`
	// Profile is the ID of a profile that is not what it was: its server
	// gave other ways (given.go), or its page was fetched again.
	Profile string `json:"profile,omitempty"`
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

// TellProfile tells subscribers that a profile is not what it was.
func (e *Engine) TellProfile(id string) { e.hub.publish(Update{Profile: id}) }

func (h *hub) publishState(status Status) {
	h.publish(Update{Status: &status})
}

// publishStatus tells subscribers the engine's status as it is now. The
// status is taken and handed on under one lock: two goroutines that
// publish at once cannot cross, so that one taken earlier (connecting)
// arrives after one taken later (failed) and is the last word.
func (e *Engine) publishStatus() {
	e.publishing.Lock()
	defer e.publishing.Unlock()
	e.hub.publishState(e.Status())
}

// handler returns a log handler that publishes every record of level at
// least level as an update.
func (h *hub) handler(level slog.Leveler) slog.Handler {
	return slog.NewJSONHandler(logWriter{h}, &slog.HandlerOptions{Level: level, ReplaceAttr: readable})
}

// readable writes a duration as people read it ("8.8s"), not as a count
// of nanoseconds.
func readable(_ []string, a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindDuration {
		return slog.String(a.Key, a.Value.Duration().String())
	}
	return a
}

// leveled is a log handler that lets through only records of level at
// least level, whatever the handler it hands them to would take.
type leveled struct {
	h     slog.Handler
	level slog.Leveler
}

func (l leveled) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= l.level.Level() && l.h.Enabled(ctx, level)
}

func (l leveled) Handle(ctx context.Context, r slog.Record) error { return l.h.Handle(ctx, r) }

func (l leveled) WithAttrs(attrs []slog.Attr) slog.Handler {
	return leveled{l.h.WithAttrs(attrs), l.level}
}

func (l leveled) WithGroup(name string) slog.Handler {
	return leveled{l.h.WithGroup(name), l.level}
}

// levelOf is the level a log kept at name lets through: "" is info; none
// lets nothing through.
func levelOf(name string) slog.Level {
	switch name {
	case config.LogDebug:
		return slog.LevelDebug
	case config.LogWarn:
		return slog.LevelWarn
	case config.LogError:
		return slog.LevelError
	case config.LogNone:
		return slog.LevelError + 100
	}
	return slog.LevelInfo
}

// noGate is the gate of a log that the settings say nothing of: every
// line goes on, to be taken or not by the handlers given (a command line's
// -v sees debug lines).
const noGate = slog.LevelDebug - 100

// SetLogLevel keeps the engine's log at the level settings name
// (config.LogSettings), from now on: what the app is shown, and, where
// the settings say, what is logged anywhere. Lines logged before stay as
// they were. "" is info for the app, and leaves the rest to the handlers
// the engine was given.
func (e *Engine) SetLogLevel(name string) {
	level := levelOf(name)
	gate := level
	if name == "" {
		gate = noGate
	}
	if e.logLevel.Level() == level && e.logGate.Level() == gate {
		return
	}
	e.logLevel.Set(level)
	e.logGate.Set(gate)
	if level <= slog.LevelInfo {
		e.log.Info("the log is kept at a new level", "level", cmp.Or(name, config.LogInfo))
	}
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
