// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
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

	// file, where set, holds the lines too, at most fileMax bytes in all
	// with the one before it (ToFile).
	file     *os.File
	filePath string
	fileMax  int64
	fileSize int64
}

// DefaultLogMax is how large a server's log file and the one before it
// may be together, where its file says nothing.
const DefaultLogMax = 20 << 20

// ToFile has the log written to path as well: a line as the API gives it,
// and when the file passes half of max it becomes path+".1" (the one
// before goes) and a new one begins, so that the two hold at most max.
// What the system's own log keeps (journald) is the program's business:
// a server writes its debug lines only here.
func (l *Logs) ToFile(path string, max int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
	}
	l.file, l.filePath, l.fileSize = f, path, st.Size()
	l.fileMax = max
	if l.fileMax <= 0 {
		l.fileMax = DefaultLogMax
	}
	l.turnLocked()
	return nil
}

// SetFileMax changes how large the log's files may be together.
func (l *Logs) SetFileMax(max int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if max <= 0 {
		max = DefaultLogMax
	}
	l.fileMax = max
	l.turnLocked()
}

// FileMax is how large the log's files may be together; 0 where there
// are none.
func (l *Logs) FileMax() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return 0
	}
	return l.fileMax
}

// FileSize is how large the log's files are together.
func (l *Logs) FileSize() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return 0
	}
	n := l.fileSize
	if st, err := os.Stat(l.filePath + ".1"); err == nil {
		n += st.Size()
	}
	return n
}

// Close closes the log's file.
func (l *Logs) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// turnLocked begins a new file where the one written to holds half of
// what the two may: the one before goes. Under mu.
func (l *Logs) turnLocked() {
	if l.file == nil || l.fileSize < l.fileMax/2 {
		return
	}
	l.file.Close()
	l.file = nil
	if err := os.Rename(l.filePath, l.filePath+".1"); err != nil {
		os.Remove(l.filePath)
	}
	f, err := os.OpenFile(l.filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return
	}
	l.file, l.fileSize = f, 0
}

// writeLocked adds line to the file, if there is one. Under mu.
func (l *Logs) writeLocked(line LogLine) {
	if l.file == nil {
		return
	}
	text := fmt.Sprintf("%s %-5s %s", line.Time.Format("2006-01-02 15:04:05"), line.Level, line.Msg)
	if line.Attrs != "" {
		text += " " + line.Attrs
	}
	n, _ := l.file.WriteString(text + "\n")
	l.fileSize += int64(n)
	l.turnLocked()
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
	l.writeLocked(line)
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

// SetLogMax changes how large the log's files may be together, in MB
// (1 to 1000), at once, and writes it to the file so that it holds after
// a start again.
func (s *Server) SetLogMax(mb int) error {
	if mb < 1 || mb > 1000 {
		return badRequest("max_mb: %d is not from 1 to 1000", mb)
	}
	if s.logs == nil {
		return &apiError{http.StatusNotFound, "this server keeps no log for the API", ErrConfig}
	}
	if _, err := s.change(func(f *File) error {
		f.LogMax = mb
		if int64(mb)<<20 == DefaultLogMax {
			f.LogMax = 0
		}
		return nil
	}); err != nil {
		return err
	}
	s.logs.SetFileMax(int64(mb) << 20)
	return nil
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
