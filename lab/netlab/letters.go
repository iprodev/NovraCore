// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

// letters is a filter that goes by the letters of the names asked for over UDP: once more
// than lettersOver of the last lettersOf names over a socket look like base32, nothing gets
// through on it any more, either way and without a word.
//
// A name looks so when one of its labels has 16 characters or more, and all that do are a-z
// and 2-7 alone.
type letters struct {
	// by is what it counts by: "socket", the client's port; "phone", all of them together; ""
	// where there is no such filter.
	by string

	mu            sync.Mutex
	seen          map[netip.AddrPort]*lastNames
	names, like   int
	short, silent int // names with no long label; packets not let through
}

const (
	lettersOver = 16
	lettersOf   = 32
)

type lastNames struct {
	like    [lettersOf]bool
	at, n   int // the next place; names so far
	before  int // names let through before it was stopped
	stopped bool
}

// passes reports whether a datagram of port 53's goes on: near is the client's end of it.
func (l *letters) passes(near netip.AddrPort, p []byte, up bool) bool {
	if l.by == "" {
		return true
	}
	if l.by == "phone" {
		near = netip.AddrPort{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.seen[near]
	if s == nil {
		if l.seen == nil {
			l.seen = map[netip.AddrPort]*lastNames{}
		}
		s = &lastNames{}
		l.seen[near] = s
	}
	if up && !s.stopped {
		if name, ok := asksFor(p); ok {
			like, long := likeBase32(name)
			l.names++
			if like {
				l.like++
			}
			if !long {
				l.short++
			}
			s.like[s.at] = like
			s.at, s.n = (s.at+1)%lettersOf, s.n+1
			of := 0
			for _, b := range s.like {
				if b {
					of++
				}
			}
			if s.stopped = of > lettersOver; !s.stopped {
				s.before++
			}
		}
	}
	if s.stopped {
		l.silent++
	}
	return !s.stopped
}

// asksFor is the name a DNS query asks about.
func asksFor(p []byte) (string, bool) {
	if len(p) < 17 || p[2]&0x80 != 0 {
		return "", false
	}
	var name []string
	for i := 12; i < len(p); {
		n := int(p[i])
		if n == 0 {
			return strings.Join(name, "."), true
		}
		if n > 63 || i+1+n > len(p) {
			break
		}
		name = append(name, string(p[i+1:i+1+n]))
		i += 1 + n
	}
	return "", false
}

func likeBase32(name string) (like, long bool) {
	for _, label := range strings.Split(strings.ToLower(name), ".") {
		if len(label) < 16 {
			continue
		}
		long = true
		if strings.Trim(label, "abcdefghijklmnopqrstuvwxyz234567") != "" {
			return false, true
		}
	}
	return long, long
}

func (l *letters) told() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	stopped, before := 0, 0
	for _, s := range l.seen {
		if s.stopped {
			stopped++
			before += s.before
		}
	}
	out := fmt.Sprintf("letters by %s: %d names, %d like base32, %d without a long label; %d of %d stopped", l.by, l.names, l.like, l.short, stopped, len(l.seen))
	if stopped > 0 {
		out += fmt.Sprintf(" (after %d names each)", before/stopped)
	}
	return out + fmt.Sprintf(", %d packets not let through", l.silent)
}
