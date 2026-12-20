// SPDX-License-Identifier: AGPL-3.0-or-later

// Package logsum folds a log line that comes again and again for the same
// thing into one line a while: the first is logged at once, and those that
// follow within the while are counted and logged as one line when it is
// over, with how many there were.
package logsum

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// most is how many things are kept count of at once; past it, a thing not
// yet counted is logged at once.
const most = 1024

// Folder folds one log line, at one level, by the thing it is of.
type Folder struct {
	log   *slog.Logger
	level slog.Level
	msg   string
	every time.Duration

	mu    sync.Mutex
	m     map[string]*folded
	timer *time.Timer
}

// folded is what came of one thing in the while: how many more lines
// than the first, and the attributes of the last.
type folded struct {
	more  int
	attrs []any
}

// New returns a Folder of the line msg, at level, folded every while.
func New(log *slog.Logger, level slog.Level, msg string, every time.Duration) *Folder {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Folder{log: log, level: level, msg: msg, every: every, m: map[string]*folded{}}
}

// Add logs the line for key, with attrs: at once if it is the first for
// key in the while, and otherwise as one line with the others when the
// while is over.
func (f *Folder) Add(key string, attrs ...any) {
	if !f.log.Enabled(context.Background(), f.level) {
		return
	}
	f.mu.Lock()
	if c, ok := f.m[key]; ok {
		c.more++
		c.attrs = attrs
		f.mu.Unlock()
		return
	}
	if len(f.m) < most {
		f.m[key] = &folded{}
		if f.timer == nil {
			f.timer = time.AfterFunc(f.every, f.flush)
		}
	}
	f.mu.Unlock()
	f.log.Log(context.Background(), f.level, f.msg, attrs...)
}

// flush logs the lines counted in the while that is over.
func (f *Folder) flush() {
	f.mu.Lock()
	m := f.m
	f.m = map[string]*folded{}
	f.timer = nil
	f.mu.Unlock()
	for _, c := range m {
		if c.more > 0 {
			f.log.Log(context.Background(), f.level, f.msg, append(c.attrs, "more", c.more, "within", f.every.String())...)
		}
	}
}

// Flush logs at once the lines counted so far.
func (f *Folder) Flush() {
	f.mu.Lock()
	t := f.timer
	f.mu.Unlock()
	if t != nil && t.Stop() {
		f.flush()
	}
}
