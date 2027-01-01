// SPDX-License-Identifier: AGPL-3.0-or-later

package logsum

import (
	"context"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// Gatherer makes one log line of those that come for several things a moment apart, which say
// the same of each: with how many there were. A nil one says nothing.
type Gatherer struct {
	log   *slog.Logger
	level slog.Level
	msg   string
	many  string // what there are several of
	every time.Duration

	mu sync.Mutex
	// under are the lines not logged yet, the first first.
	under []*gathered
}

// gathered is a line not logged yet: of whom it is, what it says, and of which things.
type gathered struct {
	group, kind string
	attrs       []any
	of          map[string]struct{}
	timer       *time.Timer
}

// NewGatherer returns a Gatherer of the line msg, at level, which says under the name many how
// many things it is of, and is logged once its group is over (Say), or every after the first.
func NewGatherer(log *slog.Logger, level slog.Level, msg, many string, every time.Duration) *Gatherer {
	return &Gatherer{log: orNone(log), level: level, msg: msg, many: many, every: every}
}

// Add has the line of group and kind, with attrs, be of thing too.
func (g *Gatherer) Add(group, kind, thing string, attrs ...any) {
	if g == nil || !g.log.Enabled(context.Background(), g.level) {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.under, func(o *gathered) bool { return o.group == group && o.kind == kind })
	if i < 0 {
		o := &gathered{group: group, kind: kind, of: map[string]struct{}{}}
		o.timer = time.AfterFunc(g.every, func() { g.say(func(p *gathered) bool { return p == o }) })
		g.under, i = append(g.under, o), len(g.under)
	}
	g.under[i].attrs = attrs
	g.under[i].of[thing] = struct{}{}
}

// Say logs what was gathered of group, which is over.
func (g *Gatherer) Say(group string) {
	g.say(func(o *gathered) bool { return o.group == group })
}

// Drop forgets what was gathered of group, and reports whether there was any.
func (g *Gatherer) Drop(group string) bool {
	return len(g.take(func(o *gathered) bool { return o.group == group })) > 0
}

func (g *Gatherer) say(which func(*gathered) bool) {
	for _, o := range g.take(which) {
		g.log.Log(context.Background(), g.level, g.msg, append(slices.Clone(o.attrs), g.many, len(o.of))...)
	}
}

func (g *Gatherer) take(which func(*gathered) bool) (out []*gathered) {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.under = slices.DeleteFunc(g.under, func(o *gathered) bool {
		if !which(o) {
			return false
		}
		o.timer.Stop()
		out = append(out, o)
		return true
	})
	return out
}

func orNone(log *slog.Logger) *slog.Logger {
	if log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return log
}
