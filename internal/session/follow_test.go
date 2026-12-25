// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"sync"
	"testing"
	"time"
)

// The window comes to what each line takes: all of it where there is much, and where there
// is little not so much more that the rest waits long.
func TestTheWindowFollowsTheLine(t *testing.T) {
	for _, c := range []struct {
		name        string
		takes       int // packets a round trip
		least, most int
	}{
		{"much", 1000, kcpMaxWindow, kcpMaxWindow},
		{"as much as it begins with", 60, 72, 144},
		{"half as much", 36, 72, 72},
		{"little", 10, 16, 20},
		{"next to none", 2, followLeast, followLeast},
	} {
		w := followed{window: 72}
		for range 40 {
			under := min(w.window, c.takes)
			w.round(under, w.window-under, 1)
		}
		if w.window < c.least || w.window > c.most {
			t.Errorf("where the line takes %s, the window is %d, not %d to %d", c.name, w.window, c.least, c.most)
		}
	}
}

// It is not made narrower while a client begins to ask; nor wider by one that takes little
// of what there is; and it stays as it is with nothing to send.
func TestTheWindowWaitsForTheClient(t *testing.T) {
	w := followed{window: 72}
	for _, r := range [][2]int{{13, 57}, {14, 90}, {25, 94}, {96, 0}} {
		if w.round(r[0], r[1], 1); w.window < 72 {
			t.Fatalf("%d taken, %d left: %d", r[0], r[1], w.window)
		}
	}
	if w.window != 144 {
		t.Errorf("after as many were taken as it let: %d", w.window)
	}
	for range 20 {
		w.round(5, 0, 1)
		w.round(0, 0, 1)
	}
	if w.window != 144 {
		t.Errorf("with little to send: %d", w.window)
	}
}

type windowTold struct {
	mu            sync.Mutex
	send, resends int
}

func (w *windowTold) SetNoDelay(_, _, resend, _ int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.resends = resend
}

func (w *windowTold) SetWindowSize(send, receive int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.send = send; receive != kcpMaxWindow {
		w.send = -1
	}
}
func (w *windowTold) GetSRTT() int32 { return 60 }
func (w *windowTold) now() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.send
}

// A client that no longer asks the server itself has the window every other has, and what is
// lost of what was under way is soon sent again.
func TestTheWindowOfOneThatAsksResolvers(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var mu sync.Mutex
	itself := true
	conn := &windowTold{send: 72}
	go follow(ctx, conn, 72, func() (int, int, bool) {
		mu.Lock()
		defer mu.Unlock()
		return 1000, 0, itself
	})
	until := func(want int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); conn.now() != want; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("the window is %d, not %d", conn.now(), want)
			}
		}
	}
	until(kcpMaxWindow)
	mu.Lock()
	itself = false
	mu.Unlock()
	until(72)
	conn.mu.Lock()
	defer conn.mu.Unlock()
	if conn.resends != followResends {
		t.Errorf("one is sent again after %d", conn.resends)
	}
}
