// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"log/slog"
	"time"
)

// What a session carries, in the log.
//
// Where a user says that nothing came through for a while, the log is to tell what filled the
// line. So each end says, where it logs that much, once a minute while the session carries
// something: over which way, how much went and came in that minute, up being from the client,
// how many streams are open, and how much waits in the session to go. A session that carries
// nothing says nothing, and wakes no one for it.

// tallyEvery is how often it is said.
const tallyEvery = time.Minute

// tally is what was said of it last.
type tally struct {
	streams  func() int // how many are open, once that can be asked
	timer    *time.Timer
	from     time.Time // since when what goes and comes is counted
	sent, in uint64    // what had gone and come by then
}

// counts gives what tells how many streams are open.
func (d *durable) counts(streams func() int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tally.streams = streams
}

// tallies has what goes and comes from now on said in a minute, where it is not to be
// already. Under mu.
func (d *durable) tallies(now time.Time) {
	if d.tally.timer != nil || d.closed || !d.log.Enabled(context.Background(), slog.LevelDebug) {
		return
	}
	d.tally.from = now
	d.tally.timer = time.AfterFunc(tallyEvery, d.sayTally)
}

func (d *durable) sayTally() {
	d.mu.Lock()
	t := &d.tally
	t.timer = nil
	if d.closed {
		d.mu.Unlock()
		return
	}
	went, came := d.next-t.sent, d.received-t.in
	t.sent, t.in = d.next, d.received
	up, down := went, came
	if d.cfg.follows > 0 { // the server's end
		up, down = came, went
	}
	waits := uint64(max(d.waiting(), 0))
	for _, w := range d.queue {
		waits += uint64(w.n)
	}
	attrs := []any{"for", roundTime(time.Since(t.from)), "KB up", kb(up), "KB down", kb(down)}
	streams, on := t.streams, d.primary
	if on != nil {
		attrs = on.said(attrs...)
	}
	d.mu.Unlock()
	if streams != nil {
		attrs = append(attrs, "streams", streams())
	}
	d.log.Debug("what the session carried", append(attrs, "KB waiting", kb(waits))...)
}

func kb(n uint64) uint64 { return (n + 512) >> 10 }
