// SPDX-License-Identifier: AGPL-3.0-or-later

package logsum

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Unmet makes one log line a while of all that programs ask for and do not reach while there is
// no connection to carry it, which each of them does again and again: of how many names and
// how many destinations it was, and how often each port was asked for. A nil one takes nothing.
type Unmet struct {
	off   func() bool
	log   *slog.Logger
	level slog.Level
	msg   string
	every time.Duration

	mu           sync.Mutex
	names, dests map[string]struct{}
	ports        map[string]int
	timer        *time.Timer
}

// portsMost is how many ports a line names; the others are one.
const portsMost = 12

// NewUnmet returns an Unmet whose line is msg, at level, once every while; off reports whether
// there is no connection.
func NewUnmet(off func() bool, log *slog.Logger, level slog.Level, msg string, every time.Duration) *Unmet {
	u := &Unmet{off: off, log: orNone(log), level: level, msg: msg, every: every}
	u.takeLocked()
	return u
}

// Name notes that name was asked for, and reports whether the line says so: not while there is a
// connection.
func (u *Unmet) Name(name string) bool {
	return u.note(func() {
		if len(u.names) < most {
			u.names[name] = struct{}{}
		}
	})
}

// Destination is Name of a destination, at port, which says what it is over where that is not
// TCP.
func (u *Unmet) Destination(dst, port string) bool {
	return u.note(func() {
		if len(u.dests) < most {
			u.dests[dst] = struct{}{}
		}
		if _, ok := u.ports[port]; !ok && len(u.ports) >= most {
			port = others
		}
		u.ports[port]++
	})
}

// others is what the ports are called that a line does not name.
const others = "others"

func (u *Unmet) note(what func()) bool {
	if u == nil || !u.off() {
		return false
	}
	if !u.log.Enabled(context.Background(), u.level) {
		return true
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	what()
	if u.timer == nil {
		u.timer = time.AfterFunc(u.every, u.Say)
	}
	return true
}

// Say logs what was noted since the last line, if anything was.
func (u *Unmet) Say() {
	u.mu.Lock()
	if u.timer == nil {
		u.mu.Unlock()
		return
	}
	u.timer.Stop()
	names, dests, ports := u.takeLocked()
	u.mu.Unlock()
	u.log.Log(context.Background(), u.level, u.msg, "names", len(names), "destinations", len(dests), "ports", sayPorts(ports), "within", u.every.String())
}

// takeLocked begins anew, and returns what was noted. Under u.mu.
func (u *Unmet) takeLocked() (names, dests map[string]struct{}, ports map[string]int) {
	names, dests, ports = u.names, u.dests, u.ports
	u.names, u.dests, u.ports, u.timer = map[string]struct{}{}, map[string]struct{}{}, map[string]int{}, nil
	return names, dests, ports
}

// sayPorts is "443 (25), 53 (3)": the one asked for most first.
func sayPorts(ports map[string]int) string {
	if len(ports) == 0 {
		return "none"
	}
	rest := ports[others]
	delete(ports, others)
	list := slices.SortedFunc(maps.Keys(ports), func(a, b string) int {
		return cmp.Or(cmp.Compare(ports[b], ports[a]), cmp.Compare(a, b))
	})
	var out []string
	for i, p := range list {
		if i < portsMost {
			out = append(out, fmt.Sprintf("%s (%d)", p, ports[p]))
		} else {
			rest += ports[p]
		}
	}
	if rest > 0 {
		out = append(out, fmt.Sprintf("%s (%d)", others, rest))
	}
	return strings.Join(out, ", ")
}
