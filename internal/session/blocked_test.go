// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// joinBlocking adds a way between a and b, over DNS if last, that when the
// switch it returns is on takes nothing and brings nothing: a write to it
// waits, as one to a KCP session whose window is full does.
func joinBlocking(t *testing.T, a, b *durable, last bool) (carried *atomic.Int64, blocked *atomic.Bool) {
	t.Helper()
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	carried, blocked = new(atomic.Int64), new(atomic.Bool)
	pass := func(from, to net.Conn) {
		buf := make([]byte, 4<<10)
		for {
			n, err := from.Read(buf)
			if err != nil {
				to.Close()
				return
			}
			for blocked.Load() {
				time.Sleep(5 * time.Millisecond)
			}
			carried.Add(int64(n))
			if _, err := to.Write(buf[:n]); err != nil {
				from.Close()
				return
			}
		}
	}
	go pass(a2, b2)
	go pass(b2, a2)
	ra, rb := a.hasReceived(), b.hasReceived()
	if _, err := a.attach(a1, rb, nil, last); err != nil {
		t.Fatal(err)
	}
	if _, err := b.attach(b1, ra, nil, last); err != nil {
		t.Fatal(err)
	}
	return carried, blocked
}

// A way that takes no more, its writer waiting in the write, is passed over
// for another that answers: what it had under way goes there.
func TestAWayThatTakesNoMoreIsPassedOver(t *testing.T) {
	cfg := quick()
	cfg.deadAfter = 30 * time.Second // passed over, not given up
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	_, blocked := joinBlocking(t, a, b, false)
	joinBlocking(t, a, b, false)
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	both(t, a, b, 4<<20, func(<-chan struct{}) {
		time.Sleep(10 * time.Millisecond)
		blocked.Store(true)
	})
	took := time.Since(start)
	t.Logf("4 MiB each way in %v, one way of two taking no more", took.Round(time.Millisecond))
	if took > 10*time.Second {
		t.Errorf("it took %v", took)
	}
}

// Alone, one that takes no more is given up as one whose ping goes
// unanswered is.
func TestAWayThatTakesNoMoreIsGivenUp(t *testing.T) {
	cfg := quick()
	cfg.window, cfg.wayWindow = 16<<20, 16<<20
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	_, blocked := joinBlocking(t, a, b, true)
	time.Sleep(200 * time.Millisecond)
	blocked.Store(true)
	start := time.Now()
	go a.Write(make([]byte, 1<<20))
	for waysOf(a) > 0 {
		if time.Since(start) > 3*cfg.deadAfter {
			t.Fatalf("a way that takes no more is not given up after %v", time.Since(start).Round(time.Millisecond))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if took := time.Since(start); took < cfg.deadAfter/2 {
		t.Errorf("given up after %v already", took)
	}
}

// A way over DNS that joins one over DNS takes the session's bytes at once,
// what the older had under way too: a client makes another only where the
// one before carries no more.
func TestANewerWayOverDNSTakesOver(t *testing.T) {
	cfg := quick()
	cfg.stallMin, cfg.deadAfter = 20*time.Second, 40*time.Second // not found silent, nor given up
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	defer a.Close()
	defer b.Close()
	_, blocked := joinBlocking(t, a, b, true)
	time.Sleep(200 * time.Millisecond)
	start := time.Now()
	both(t, a, b, 4<<20, func(<-chan struct{}) {
		time.Sleep(10 * time.Millisecond)
		blocked.Store(true)
		time.Sleep(300 * time.Millisecond)
		joinBlocking(t, a, b, true)
	})
	took := time.Since(start)
	t.Logf("4 MiB each way in %v, the way over DNS made anew", took.Round(time.Millisecond))
	if took > 10*time.Second {
		t.Errorf("it took %v", took)
	}
}
