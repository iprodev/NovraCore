// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// said are what a client's log says of how its connection goes, and what is
// told of each.
var said = []struct{ line, short string }{
	{"msg=connected ", "connected"},
	{"the connection was lost; connecting again", "lost"},
	{"moved to another way", "moved"},
	{"nothing comes on the connection any more though", "suspected"},
	{"answers, and carries the session", "made anew"},
	{"the network stopped the connection before, not the line", "stopped by the network"},
	{"tried first again", "first again"},
	{"the others are tried first for a while", "last now"},
	{"filled with more", "filled with more"},
	{"a chain connected, and then nothing more came through it", "came up and stopped"},
}

var (
	logTime  = regexp.MustCompile(`time=(\S+)`)
	logChain = regexp.MustCompile(`chain="?([^"\n]*?)"?( \w+=|$)`)
)

// saidAt is when a line of the client's log was written.
func saidAt(line string) (time.Time, bool) {
	m := logTime.FindStringSubmatch(line)
	if m == nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, m[1])
	return at, err == nil
}

// events says when the client connected, lost the connection, or moved, and how
// long nothing was answered, from when it began.
func events(o *options, u *user, log []byte, began time.Time) {
	var b strings.Builder
	for _, line := range strings.Split(string(log), "\n") {
		for _, s := range said {
			if !strings.Contains(line, s.line) {
				continue
			}
			m := logTime.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			at, err := time.Parse(time.RFC3339Nano, m[1])
			if err != nil {
				continue
			}
			fmt.Fprintf(&b, "  %.2f %s", at.Sub(began).Seconds(), s.short)
			if c := logChain.FindStringSubmatch(line); c != nil && (s.short == "connected" || s.short == "moved" || s.short == "came up and stopped") {
				fmt.Fprintf(&b, " (%s)", strings.TrimSuffix(strings.TrimPrefix(c[1], "relay > "), " > direct"))
			}
			b.WriteString(";")
		}
	}
	// The gaps: from a message that was the last answered in time to the next
	// one that was.
	u.mu.Lock()
	defer u.mu.Unlock()
	var gaps []string
	var good time.Time
	all := time.Duration(0)
	for i, sent := range u.sent {
		d, ok := u.took[i]
		if !ok || d > 2*time.Second {
			continue
		}
		if !good.IsZero() {
			if gap := sent.Sub(good); gap > 1500*time.Millisecond {
				gaps = append(gaps, fmt.Sprintf("%.1f s at %.1f", gap.Seconds(), good.Sub(began).Seconds()))
				all += gap
			}
		}
		good = sent
	}
	fmt.Printf("%-34s%s\n%-34s  not answered for: %s (%.1f s in all)\n", "", b.String(), "", strings.Join(gaps, ", "), all.Seconds())
	// How long after the filter stopped each connection the next was made.
	o.rule.mu.Lock()
	defer o.rule.mu.Unlock()
	var after []float64
	for _, f := range o.rule.all {
		if f.stoppedAt.IsZero() {
			continue
		}
		next := time.Duration(0)
		for _, g := range o.rule.all {
			if d := g.began.Sub(f.stoppedAt); d > 0 && (next == 0 || d < next) {
				next = d
			}
		}
		if next > 0 {
			after = append(after, next.Seconds())
		}
	}
	slices.Sort(after)
	if n := len(after); n > 0 {
		sum := 0.0
		for _, v := range after {
			sum += v
		}
		fmt.Printf("%-34s  another connection made after one was stopped: %d times, mean %.2f s, half within %.2f, the longest %.2f\n", "", n, sum/float64(n), after[n/2], after[n-1])
	}
}
