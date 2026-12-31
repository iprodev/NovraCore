// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A phone that sleeps: its programs stand still, and their clock with them (the one on the wall
// goes on); nothing reaches it, and it sends nothing. SIGSTOP alone holds a program whose clock
// goes on. A client built with the overlay of lab/sleep takes the time it was held, which is in
// the file NOVRA_LAB_HELD names, off its own clock: to it no time has passed.

// fallsAsleep is how long after the program was stopped something still comes to its machine: the
// program reads that once it wakes.
const fallsAsleep = 150 * time.Millisecond

// sleeps are when the client's machine sleeps, and how long, since the user is there.
type sleeps struct {
	naps []nap
	// dozes: the user comes back after the last of them alone; between them the machine wakes for a
	// moment by itself, as a phone in a pocket does.
	dozes bool
	held  *os.File
	sum   time.Duration
	wg    sync.WaitGroup
	mu    sync.Mutex
	said  []string
}

type nap struct{ at, long time.Duration }

// newSleeps reads them, as at/for with commas, and makes the file that says how long the client
// was held; env is what the client is to be told.
func newSleeps(o *options) (s *sleeps, env []string, err error) {
	if o.sleep == "" {
		return nil, nil, nil
	}
	s = &sleeps{dozes: o.dozes}
	for _, one := range split(o.sleep) {
		at, long := span(one, "/")
		s.naps = append(s.naps, nap{at, long})
	}
	path := filepath.Join(o.work, "held")
	if err := os.WriteFile(path, make([]byte, 4096), 0o600); err != nil {
		return nil, nil, err
	}
	if s.held, err = os.OpenFile(path, os.O_RDWR, 0); err != nil {
		return nil, nil, err
	}
	if !o.clockGoesOn {
		env = []string{"NOVRA_LAB_HELD=" + path}
	}
	return s, env, nil
}

// begin has the machine of c sleep when it is to.
func (s *sleeps) begin(c *exec.Cmd, l *line, u *user) {
	if s == nil {
		return
	}
	for i, n := range s.naps {
		s.wg.Add(1)
		time.AfterFunc(n.at, func() {
			defer s.wg.Done()
			s.sleep(c, l, u, n.long, !s.dozes || i == len(s.naps)-1)
		})
	}
}

func (s *sleeps) sleep(c *exec.Cmd, l *line, u *user, long time.Duration, wakes bool) {
	u.asleep.Store(true)
	c.Process.Signal(syscall.SIGSTOP)
	began := time.Now()
	time.Sleep(fallsAsleep)
	l.asleep.Store(true)
	time.Sleep(long - fallsAsleep)
	// Its clock had gone on for as long as the program was held, when it goes on.
	s.sum += time.Since(began)
	s.held.WriteAt(binary.LittleEndian.AppendUint64(nil, uint64(s.sum)), 0)
	l.asleep.Store(false)
	c.Process.Signal(syscall.SIGCONT)
	if !wakes {
		return
	}
	woke := time.Now()
	before := u.count()
	u.asleep.Store(false)
	u.wake()
	said := u.afterSleep(before, woke)
	s.mu.Lock()
	s.said = append(s.said, said)
	s.mu.Unlock()
}

// told is how soon the user was answered after each.
func (s *sleeps) told() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.said, ", ")
}

// afterSleep waits for the first message answered of those sent after the
// machine woke, and says how long that was.
func (u *user) afterSleep(before int, woke time.Time) string {
	for time.Since(woke) < 60*time.Second {
		u.mu.Lock()
		for i := before; i < len(u.sent); i++ {
			if d, ok := u.took[i]; ok && u.sent[i].After(woke) {
				s := fmt.Sprintf("answered again %.2f s after it woke", u.sent[i].Add(d).Sub(woke).Seconds())
				u.mu.Unlock()
				return s
			}
		}
		u.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	return "no answer within a minute after it woke"
}

// wake has the user look at the phone at once.
func (u *user) wake() {
	select {
	case u.woken <- struct{}{}:
	default:
	}
}
