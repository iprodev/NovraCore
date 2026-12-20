// SPDX-License-Identifier: AGPL-3.0-or-later

package logsum

import (
	"bytes"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a buffer written by the Folder's timer and read by the
// test.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestFolded: of many lines for one thing, the first is logged at once and
// the rest as one line, with how many there were; a thing seen once is
// logged once.
func TestFolded(t *testing.T) {
	var buf lockedBuffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f := New(log, slog.LevelDebug, "a destination was not reached", 50*time.Millisecond)
	for i := 0; i < 30; i++ {
		f.Add("a:443", "dst", "a:443", "n", i)
	}
	f.Add("b:443", "dst", "b:443")
	if got := strings.Count(buf.String(), "\n"); got != 2 {
		t.Fatalf("%d lines before the while is over, want 2:\n%s", got, buf.String())
	}
	time.Sleep(150 * time.Millisecond)
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[2], "dst=a:443 n=29 more=29 within=50ms") {
		t.Fatalf("lines:\n%s", buf.String())
	}
	f.Add("a:443", "dst", "a:443", "n", 30)
	if got := strings.Count(buf.String(), "\n"); got != 4 {
		t.Errorf("the first line of a new while was not logged at once:\n%s", buf.String())
	}
}

// TestNotAtThisLevel: nothing is counted when the level is not logged.
func TestNotAtThisLevel(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	f := New(log, slog.LevelDebug, "x", time.Hour)
	f.Add("k")
	if buf.Len() != 0 || len(f.m) != 0 {
		t.Errorf("logged or counted at a level not logged: %q", buf.String())
	}
}
