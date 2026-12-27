// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/internal/limits"
	"github.com/iprodev/novracore/internal/transport"
)

// said is a connection whose far end answers what it is asked after rtt; 0, never.
type said struct {
	mu     sync.Mutex
	rtt    time.Duration
	since  time.Time
	heard  time.Time
	spare  bool
	ended  bool
	inTime time.Time
}

func (s *said) Owes() (since, heard time.Time, spare bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.since, s.heard, s.spare
}

func (s *said) End() { s.mu.Lock(); defer s.mu.Unlock(); s.ended, s.inTime = true, time.Now() }

func (s *said) over() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.ended }

func (s *said) endedAt() time.Time { s.mu.Lock(); defer s.mu.Unlock(); return s.inTime }

// set changes it, as fn does.
func (s *said) set(fn func()) { s.mu.Lock(); defer s.mu.Unlock(); fn() }

func (s *said) Ask() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.since.IsZero() {
		s.since = time.Now()
	}
	if s.rtt > 0 {
		time.AfterFunc(s.rtt, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.since, s.heard = time.Time{}, time.Now()
		})
	}
	return seatOwes + 2*s.rtt
}

// At most as many connections as the way lets a device have: a dead one gives its place, and
// one more is turned away only where each answers.
func TestSeats(t *testing.T) {
	const way = "reality:443"
	dev := deviceOf([]byte{1}, "phone", "203.0.113.7:40000")
	setup := func(most int) (*seats, func() (*seat, bool), func(s *seat, rtt time.Duration) *said) {
		ss := &seats{}
		log := slog.New(slog.DiscardHandler)
		take := func() (*seat, bool) { return ss.take(context.Background(), dev, way, func() int { return most }, log) }
		carry := func(s *seat, rtt time.Duration) *said {
			w := &said{rtt: rtt, heard: time.Now()}
			s.carries(w)
			return w
		}
		return ss, take, carry
	}
	run := func(name string, f func(t *testing.T)) {
		t.Run(name, func(t *testing.T) { synctest.Test(t, f) })
	}

	run("each answers", func(t *testing.T) {
		ss, take, carry := setup(2)
		var ways []*said
		for range 2 {
			s, ok := take()
			if !ok {
				t.Fatal("there is room")
			}
			ways = append(ways, carry(s, 200*time.Millisecond))
		}
		began := time.Now()
		if _, ok := take(); ok {
			t.Error("a third, with two that answer")
		}
		if took := time.Since(began); took < time.Second || took > 2*time.Second {
			t.Errorf("turned away after %v", took)
		}
		for i, w := range ways {
			if w.over() {
				t.Errorf("connection %d was ended", i)
			}
		}
		// Another device's, and another way's, are not counted with them.
		if _, ok := ss.take(t.Context(), deviceOf([]byte{1}, "tablet", ""), way, func() int { return 2 }, slog.New(slog.DiscardHandler)); !ok {
			t.Error("another device's was turned away")
		}
		if _, ok := ss.take(t.Context(), dev, "cdn:443", func() int { return 2 }, slog.New(slog.DiscardHandler)); !ok {
			t.Error("another way's was turned away")
		}
	})

	run("one that is dead, and owes an answer", func(t *testing.T) {
		_, take, carry := setup(2)
		a, _ := take()
		dead := carry(a, 0)
		dead.set(func() { dead.since = time.Now() })
		b, _ := take()
		carry(b, 100*time.Millisecond)
		time.Sleep(1100 * time.Millisecond)
		began := time.Now()
		if _, ok := take(); !ok || time.Since(began) > 0 {
			t.Errorf("%v, after %v", ok, time.Since(began))
		}
		if !dead.over() {
			t.Error("the dead one is there yet")
		}
	})

	run("one that is dead, and owes nothing", func(t *testing.T) {
		_, take, carry := setup(2)
		a, _ := take()
		dead := carry(a, 0)
		b, _ := take()
		other := carry(b, 1300*time.Millisecond) // a slow line
		time.Sleep(time.Minute)
		began := time.Now()
		if _, ok := take(); !ok || time.Since(began) > seatOwes+100*time.Millisecond {
			t.Errorf("%v, after %v", ok, time.Since(began))
		}
		if !dead.over() && !other.over() {
			t.Error("none gave its place")
		}
	})

	run("one that is done", func(t *testing.T) {
		_, take, carry := setup(2)
		a, _ := take()
		done := carry(a, 100*time.Millisecond)
		done.spare = true
		b, _ := take()
		carry(b, 100*time.Millisecond)
		if _, ok := take(); !ok || !done.over() {
			t.Error("the one that nothing more goes on has its place yet")
		}
	})

	run("silent while another answers", func(t *testing.T) {
		_, take, carry := setup(4)
		a, _ := take()
		dead := carry(a, 0)
		dead.set(func() { dead.since = time.Now() })
		b, _ := take()
		other := carry(b, 100*time.Millisecond)
		began := time.Now()
		for time.Since(began) < 10*time.Second {
			other.Ask()
			time.Sleep(200 * time.Millisecond)
		}
		if at := dead.endedAt().Sub(began); !dead.over() || at < seatDead || at > seatDead+2*seatLook {
			t.Errorf("the dead one was ended after %v", at)
		}
		// And the phone sleeps: the last is kept.
		other.set(func() { other.rtt = 0 })
		other.Ask()
		time.Sleep(time.Minute)
		if other.over() {
			t.Error("the last one was ended")
		}
		// It wakes, and has its place anew.
		for range 4 {
			s, ok := take()
			if !ok {
				t.Fatal("it stands before the door")
			}
			carry(s, 100*time.Millisecond)
		}
		if !other.over() {
			t.Error("five connections, of four")
		}
		for _, s := range []*seat{a, b} {
			s.leave() // as each does once it is over
		}
	})

	run("both silent", func(t *testing.T) {
		_, take, carry := setup(4)
		var ways []*said
		for range 2 {
			s, _ := take()
			w := carry(s, 0)
			w.Ask()
			ways = append(ways, w)
		}
		time.Sleep(time.Minute)
		if ways[0].over() || ways[1].over() {
			t.Error("one was ended with no other answering")
		}
	})

	run("without a bound", func(t *testing.T) {
		ss, take, carry := setup(0)
		var ways []*said
		for i := range 20 {
			s, ok := take()
			if !ok {
				t.Fatal("turned away")
			}
			w := carry(s, 100*time.Millisecond)
			if i%2 == 0 {
				w.set(func() { w.rtt = 0 })
			}
			w.Ask()
			ways = append(ways, w)
		}
		time.Sleep(time.Minute)
		for _, w := range ways {
			if w.over() {
				t.Fatal("one was ended")
			}
		}
		if ss.looking {
			t.Error("they are looked over, with no way that has a bound")
		}
	})

	t.Run("said once a minute", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var out bytes.Buffer
			log := slog.New(slog.NewTextHandler(&out, nil))
			ss := &seats{}
			take := func() (*seat, bool) { return ss.take(t.Context(), dev, way, func() int { return 2 }, log) }
			for range 2 {
				s, _ := take()
				s.carries(&said{rtt: 10 * time.Millisecond, heard: time.Now()})
			}
			for range 5 {
				if _, ok := take(); ok {
					t.Fatal("a third")
				}
			}
			time.Sleep(2 * seatSays)
			synctest.Wait()
			if n := strings.Count(out.String(), "\n"); n != 1 || !strings.Contains(out.String(), "connections=5") {
				t.Errorf("%d lines: %s", n, out.String())
			}
		})
	})
}

// A client opens no more connections than its server lets it, and leaves room for the one
// that comes in another's place: none is turned away, whether or not the network stops them,
// and what waits does not wait longer than without.
func TestNoMoreConnectionsThanItMay(t *testing.T) {
	for _, tc := range []struct {
		name        string
		most, lanes int
		stops       int64 // after so many bytes from the server
		learned     *limits.Limits
		up          int // lanes there are to be, 0 where it does not matter
	}{
		{name: "two", most: 2, lanes: 4, up: 1},
		{name: "three", most: 3, lanes: 4, up: 2},
		{name: "none said", most: 0, lanes: 3, up: 3},
		{name: "four, each stopped soon", most: 4, lanes: 2, stops: 70 << 10},
		{name: "eight, and short ones", most: 8, lanes: 2, stops: 70 << 10, learned: limits.New(fewLearned(131, true), nil, nil)},
		{name: "three, and short ones", most: 3, lanes: 2, stops: 70 << 10, learned: limits.New(fewLearned(131, true), nil, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var out lockedBuffer
			srv := startEchoServerWith(t, true, func(cfg *ServerConfig) {
				cfg.Way = "tls"
				cfg.DeviceConns = func() int { return tc.most }
				cfg.Logger = slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
			})
			w := newChokingWay(t, srv.addr)
			w.after.Store(tc.stops)
			seats := &transport.Seats{}
			tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), transport.Env{
				Trial: transport.NewGate(), Lanes: tc.lanes, Seats: seats, Limits: func() *limits.Limits { return tc.learned }})
			stream, err := tn.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			var longest time.Duration
			most := 0
			for end := time.Now().Add(9 * time.Second); time.Now().Before(end); time.Sleep(40 * time.Millisecond) {
				longest = max(longest, askEcho(t, stream, 20<<10))
				srv.sessions.seats.mu.Lock()
				for _, list := range srv.sessions.seats.by {
					most = max(most, len(list))
				}
				srv.sessions.seats.mu.Unlock()
			}
			if tc.up > 0 {
				tn.mu.Lock()
				up := 0
				for _, ln := range tn.lanes {
					if ln.cs != nil && !ln.cs.dead() {
						up++
					}
				}
				tn.mu.Unlock()
				if up != tc.up {
					t.Errorf("%d connections, and %d are to be", up, tc.up)
				}
			}
			srv.sessions.seats.mu.Lock()
			turned := srv.sessions.seats.turned["tls"]
			srv.sessions.seats.mu.Unlock()
			t.Logf("%d at once at the most, %d made, an answer took %v at the most, %d turned away", most, w.made.Load(), longest, turned)
			if turned > 0 {
				t.Errorf("%d were turned away", turned)
			}
			if tc.most > 0 && most > tc.most {
				t.Errorf("%d at once, of %d", most, tc.most)
			}
			if tc.learned != nil && longest > time.Second {
				t.Errorf("an answer took %v", longest)
			}
		})
	}
}
