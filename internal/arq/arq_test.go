// SPDX-License-Identifier: AGPL-3.0-or-later

package arq

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// way is a way over DNS as a session has it: so many queries a second go from one end, each
// with room for up of the one end's packets, and each is answered by the other, with room for
// down of its; some of either are lost, and some take longer than others.
type way struct {
	client, server *Conn
	each           time.Duration // between two queries
	up, down       int
	lossUp         float64
	lossDown       float64
	trips          []time.Duration // of the resolvers, there and back, one after another
	silent         func(at time.Duration) bool

	mu                       sync.Mutex
	queries, empty, answered int
	carried                  int // bytes of the server's packets that came
}

// run asks till done is closed.
func (w *way) run(done <-chan struct{}) {
	began := time.Now()
	tick := time.NewTicker(w.each)
	defer tick.Stop()
	fill := func(c *Conn, room int) (out [][]byte) {
		for p := c.Next(room, true); p != nil; p = c.Next(room, true) {
			out = append(out, p)
			room -= len(p) + 2
		}
		return out
	}
	for n := 0; ; n++ {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		packets := fill(w.client, w.up)
		trip := w.trips[n%len(w.trips)]
		w.mu.Lock()
		w.queries++
		w.mu.Unlock()
		lost := func(p float64) bool {
			return mrand.Float64() < p || w.silent != nil && w.silent(time.Since(began))
		}
		if lost(w.lossUp) {
			continue
		}
		time.AfterFunc(trip/2, func() {
			for _, p := range packets {
				w.server.Input(p)
			}
			answer := fill(w.server, w.down)
			if lost(w.lossDown) {
				return
			}
			time.AfterFunc(trip/2, func() {
				w.mu.Lock()
				if w.answered++; len(answer) == 0 {
					w.empty++
				}
				for _, p := range answer {
					w.carried += len(p)
				}
				w.mu.Unlock()
				for _, p := range answer {
					w.client.Input(p)
				}
			})
		})
	}
}

func pair(mtuUp, mtuDown int) (client, server *Conn) {
	return New(7, mtuUp, nil, nil), New(7, mtuDown, nil, nil)
}

// sends has from say size bytes, which to is to get as they were, and returns how long that took.
func sends(t *testing.T, from, to *Conn, size int) time.Duration {
	t.Helper()
	want := make([]byte, size)
	rand.Read(want)
	began := time.Now()
	go from.Write(want)
	got := make([]byte, size)
	if _, err := io.ReadFull(to, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("what came is not what was said")
	}
	return time.Since(began)
}

func TestBothWaysOverAWayThatLoses(t *testing.T) {
	for _, loss := range []float64{0, 0.1, 0.4} {
		t.Run(fmt.Sprint(loss), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := pair(121, 930)
				w := &way{client: c, server: s, each: 20 * time.Millisecond, up: 121, down: 930, lossUp: loss, lossDown: loss,
					trips: []time.Duration{150 * time.Millisecond, 400 * time.Millisecond}}
				done := make(chan struct{})
				go w.run(done)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					d := sends(t, s, c, 200<<10)
					t.Logf("down 200 KB in %v, %+v", d, s.Stats())
				}()
				go func() {
					defer wg.Done()
					d := sends(t, c, s, 20<<10)
					t.Logf("up 20 KB in %v, %+v", d, c.Stats())
				}()
				wg.Wait()
				close(done)
				c.Close()
				s.Close()
			})
		})
	}
}

// What the link lets through is what the session gets: with a third of all lost, as little as
// may be goes twice.
func TestWhatIsLostGoesAgainOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(121, 173)
		w := &way{client: c, server: s, each: 15 * time.Millisecond, up: 121, down: 173, lossUp: 0.2, lossDown: 0.2,
			trips: []time.Duration{200 * time.Millisecond, 300 * time.Millisecond, 250 * time.Millisecond}}
		done := make(chan struct{})
		go w.run(done)
		const size = 100 << 10
		d := sends(t, s, c, size)
		close(done)
		w.mu.Lock()
		defer w.mu.Unlock()
		t.Logf("%d queries, %d answers, %d of them empty, in %v; %+v", w.queries, w.answered, w.empty, d, s.Stats())
		if best := float64(w.answered) * (173 - headerLen); size < 0.75*best {
			t.Errorf("%d answers would have brought %.0f bytes, and brought %d", w.answered, best, size)
		}
		c.Close()
		s.Close()
	})
}

var _ net.Conn = (*Conn)(nil)
