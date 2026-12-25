// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"io"
	"testing"
	"time"
)

// shorter is cfg with all that has to do with pings a tenth as long.
func shorter(cfg durableConfig) durableConfig {
	for _, d := range []*time.Duration{&cfg.pingEvery, &cfg.stallMin, &cfg.youngFor, &cfg.youngPing, &cfg.youngQuiet, &cfg.firstPing[0], &cfg.firstPing[1]} {
		*d /= 10
	}
	return cfg
}

// The writer of a way wakes for what it has to do, and sleeps otherwise: each
// time costs a server a little for every way of everybody, and a phone its
// battery. It woke some 900 times a second while a way was heard and had not
// been pinged for a while, as nearly every way is, and while a ping was not
// answered.
func TestAWayWakesForWhatItHasToDo(t *testing.T) {
	const (
		most = 50 // a second
		span = 2 * time.Second
	)
	// quiet looks at ways for span, and says which woke too often.
	quiet := func(t *testing.T, when string, ways ...*way) {
		t.Helper()
		before := make([]uint64, len(ways))
		for i, w := range ways {
			before[i] = w.wakes.Load()
		}
		time.Sleep(span)
		for i, w := range ways {
			end := []string{"the client", "the server"}[i%2]
			a := float64(w.wakes.Load()-before[i]) / span.Seconds()
			if a > most {
				t.Errorf("%s: %s's writer woke %.0f times a second", when, end, a)
			} else {
				t.Logf("%s: %s's writer woke %.1f times a second", when, end, a)
			}
		}
	}
	begin := func(t *testing.T) (a, b *durable) {
		client, server := shorter(clientDurable), shorter(serverDurable)
		client.quietDead = 0 // a way that stops is kept, for the test to see
		a, b = newDurable(client, nil), newDurable(server, nil)
		t.Cleanup(func() { a.Close(); b.Close() })
		return a, b
	}
	old := func(a *durable) { time.Sleep(a.cfg.youngFor + a.cfg.pingEvery*3/2) }

	t.Run("idle", func(t *testing.T) {
		t.Parallel()
		a, b := begin(t)
		joinWay(t, a, b, 0, false)
		old(a)
		quiet(t, "nothing goes on it", a.ways[0], b.ways[0])
	})
	t.Run("in use", func(t *testing.T) {
		t.Parallel()
		a, b := begin(t)
		joinWay(t, a, b, 0, false)
		for _, d := range []*durable{a, b} {
			go io.Copy(io.Discard, d)
			go func() {
				for _, err := d.Write(make([]byte, 100)); err == nil; _, err = d.Write(make([]byte, 100)) {
					time.Sleep(200 * time.Millisecond)
				}
			}()
		}
		old(a)
		quiet(t, "a little goes on it each way, five times a second", a.ways[0], b.ways[0])
	})
	t.Run("silent", func(t *testing.T) {
		t.Parallel()
		a, b := begin(t)
		_, held := joinWay(t, a, b, 0, false)
		old(a)
		held.Store(true)
		time.Sleep(a.cfg.pingEvery * 3)
		quiet(t, "nothing comes on it any more", a.ways[0], b.ways[0])
	})
	t.Run("answers again", func(t *testing.T) {
		t.Parallel()
		a, b := begin(t)
		_, held := joinWay(t, a, b, 0, false)
		joinWay(t, a, b, 0, false)
		old(a)
		held.Store(true)
		time.Sleep(a.cfg.pingEvery * 3)
		first := []*way{a.ways[0], b.ways[0]}
		for i, d := range []*durable{a, b} {
			d.mu.Lock()
			if !first[i].stalled {
				t.Errorf("end %d did not pass over the way on which nothing comes", i)
			}
			d.mu.Unlock()
		}
		quiet(t, "passed over", first...)
		held.Store(false)
		quiet(t, "answering again", first...)
		// And it is asked as any other is, by one end or the other.
		for i, d := range []*durable{a, b} {
			d.mu.Lock()
			if last := time.Since(first[i].heard); last > d.cfg.pingEvery*2 {
				t.Errorf("end %d last heard the way that answers again %v ago", i, last)
			}
			d.mu.Unlock()
		}
	})
}

// What comes on a way makes an answer due on it, also where this end says that
// it came on another: the way is asked soon after nothing more does.
func TestAWayIsAskedSoonAfterWhatCameOnIt(t *testing.T) {
	client := clientDurable
	client.youngPing = 0 // asked for nothing else for six seconds at the least
	server := serverDurable
	server.firstPing = [2]time.Duration{20 * time.Second, 21 * time.Second}
	a, b := newDurable(client, nil), newDurable(server, nil)
	defer a.Close()
	defer b.Close()
	joinWay(t, a, b, 0, false)
	joinWay(t, a, b, 0, false)
	time.Sleep(200 * time.Millisecond) // each asked once, as it was made
	b.mu.Lock()
	b.primary = b.ways[1]
	b.mu.Unlock()
	second := a.ways[1]
	if _, err := b.Write(make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(a, make([]byte, 1000)); err != nil {
		t.Fatal(err)
	}
	came := time.Now()
	a.mu.Lock()
	if a.primary == second {
		t.Fatal("the client says what it had on the way it came on")
	}
	a.mu.Unlock()
	for {
		a.mu.Lock()
		asked := second.lastPing.After(came)
		a.mu.Unlock()
		took := time.Since(came)
		if asked {
			t.Logf("the way was asked %v after what came on it", took.Round(time.Millisecond))
			return
		}
		if took > 2*client.soonPing {
			t.Fatalf("the way was not asked in %v", took)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A way that is given less for a moment (nearDip) goes on as that ends, though
// nothing is heard then.
func TestAWriterWakesForMoreRoom(t *testing.T) {
	d := newDurable(clientDurable, nil)
	now := time.Now()
	w := &way{began: now.Add(-time.Minute), heard: now, lastPing: now, spread: 1}
	w.flow = flow{nearAt: now.Add(-nearSpan/2 - 100*time.Millisecond), took: 500 * time.Millisecond, quick: [2]float64{100 << 10}, full: true}
	d.ways, d.primary = []*way{w}, w
	if next := d.nextWake(w); next < time.Second {
		t.Errorf("with nothing to go it wakes in %v", next)
	}
	d.written = 1 << 20
	if next := d.nextWake(w); next > 400*time.Millisecond || next < 300*time.Millisecond {
		t.Errorf("there is more room in 400 ms, and it wakes in %v", next)
	}
}
