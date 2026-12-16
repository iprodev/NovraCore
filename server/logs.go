// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Logs keeps a server's last log lines, for the management API (a panel
// shows them), and the level it logs at, which can change while it runs.
// A program that serves a Server makes its logger with Logs' Handler and
// gives the Server the Logs (UseLogs).
type Logs struct {
	level slog.LevelVar

	mu    sync.Mutex
	lines []LogLine // a ring of at most keepLines
	next  int       // where the next line goes once the ring is full
	size  int       // bytes the lines hold, about
	seq   uint64
}

// LogLine is one line of the log.
type LogLine struct {
	Seq   uint64    `json:"seq"`
	Time  time.Time `json:"time"`
	Level string    `json:"level"`
	Msg   string    `json:"msg"`
	// Attrs are the line's values, key=value as the log writes them.
	Attrs string `json:"attrs,omitempty"`
}

const (
	keepLines = 5000
	keepBytes = 2 << 20
)

// NewLogs keeps lines at level and above.
func NewLogs(level slog.Level) *Logs {
	l := &Logs{}
	l.level.Set(level)
	return l
}

// Level is the level the log is kept at.
func (l *Logs) Level() slog.Level { return l.level.Level() }

// SetLevel changes the level, at once.
func (l *Logs) SetLevel(level slog.Level) { l.level.Set(level) }

// Handler logs to out, which should take every level (the level is
// Logs'), and keeps what it logs.
func (l *Logs) Handler(out slog.Handler) slog.Handler {
	return &logsHandler{logs: l, out: out}
}

// After returns the lines after seq, at most limit, oldest first, and the
// last line's number: a caller asks again after it.
func (l *Logs) After(seq uint64, limit int) ([]LogLine, uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > keepLines {
		limit = keepLines
	}
	ordered := make([]LogLine, 0, len(l.lines))
	if len(l.lines) == keepLines {
		ordered = append(ordered, l.lines[l.next:]...)
		ordered = append(ordered, l.lines[:l.next]...)
	} else {
		ordered = append(ordered, l.lines...)
	}
	var out []LogLine
	for _, line := range ordered {
		if line.Seq > seq {
			out = append(out, line)
		}
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, l.seq
}

func (l *Logs) keep(line LogLine) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	line.Seq = l.seq
	n := len(line.Msg) + len(line.Attrs) + 48
	if len(l.lines) < keepLines {
		l.lines = append(l.lines, line)
	} else {
		l.size -= len(l.lines[l.next].Msg) + len(l.lines[l.next].Attrs) + 48
		l.lines[l.next] = line
		l.next = (l.next + 1) % keepLines
	}
	l.size += n
	// Too many bytes: the oldest go, a few at a time.
	for l.size > keepBytes && len(l.lines) > 1 {
		ordered := append(append([]LogLine(nil), l.lines[l.next:]...), l.lines[:l.next]...)
		drop := len(ordered) / 10
		for _, d := range ordered[:drop] {
			l.size -= len(d.Msg) + len(d.Attrs) + 48
		}
		l.lines, l.next = ordered[drop:], 0
	}
}

// logsHandler writes to out and keeps what it writes in logs.
type logsHandler struct {
	logs   *Logs
	out    slog.Handler
	prefix string // the attributes given with WithAttrs, as text
	group  string // the groups given with WithGroup, "a.b."
}

func (h *logsHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.logs.level.Level()
}

func (h *logsHandler) Handle(ctx context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(h.prefix)
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, h.group, a)
		return true
	})
	h.logs.keep(LogLine{Time: r.Time, Level: r.Level.String(), Msg: r.Message, Attrs: strings.TrimSpace(b.String())})
	if h.out.Enabled(ctx, r.Level) {
		return h.out.Handle(ctx, r)
	}
	return nil
}

func (h *logsHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	var b strings.Builder
	b.WriteString(h.prefix)
	for _, a := range attrs {
		writeAttr(&b, h.group, a)
	}
	return &logsHandler{logs: h.logs, out: h.out.WithAttrs(attrs), prefix: b.String(), group: h.group}
}

func (h *logsHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &logsHandler{logs: h.logs, out: h.out.WithGroup(name), prefix: h.prefix, group: h.group + name + "."}
}

// writeAttr writes a as key=value, quoted where it holds spaces or
// quotes, as a text log does.
func writeAttr(b *strings.Builder, group string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		g := group
		if a.Key != "" {
			g += a.Key + "."
		}
		for _, x := range a.Value.Group() {
			writeAttr(b, g, x)
		}
		return
	}
	v := a.Value.String()
	if a.Value.Kind() == slog.KindDuration {
		v = a.Value.Duration().String()
	}
	if v == "" || strings.ContainsAny(v, " \t\n\"=") {
		v = strconv.Quote(v)
	}
	b.WriteString(" ")
	b.WriteString(group + a.Key)
	b.WriteString("=")
	b.WriteString(v)
}

// levelOf reads a level by its name; "" is info.
func levelOf(name string) (slog.Level, bool) {
	switch strings.ToLower(name) {
	case "debug":
		return slog.LevelDebug, true
	case "", "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	}
	return 0, false
}

// levelName is the name the file and the API give level.
func levelName(level slog.Level) string {
	switch {
	case level <= slog.LevelDebug:
		return "debug"
	case level <= slog.LevelInfo:
		return "info"
	case level <= slog.LevelWarn:
		return "warn"
	}
	return "error"
}

// SetLogLevel changes the level the log is kept at, at once, and writes it
// to the file so that it holds after a start again.
func (s *Server) SetLogLevel(name string) error {
	level, ok := levelOf(name)
	if !ok || name == "" {
		return badRequest("level: %q is not debug, info, warn or error", name)
	}
	if s.logs == nil {
		return &apiError{http.StatusNotFound, "this server keeps no log for the API", ErrConfig}
	}
	if _, err := s.change(func(f *File) error {
		f.Log = levelName(level)
		if f.Log == "info" {
			f.Log = ""
		}
		return nil
	}); err != nil {
		return err
	}
	s.logs.SetLevel(level)
	return nil
}
