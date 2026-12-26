// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

// way is a road to a server as the connections begun on it have it.
type way struct {
	far  int           // how many routers there are, the server itself counted
	trip time.Duration // there and back
	// says: a router tells of what ended there.
	says bool
	// lost has the first packet lost of the n'th connection through ttl routers, from
	// 0; late, how much longer it takes.
	lost func(ttl, n int) bool
	late func(ttl, n int) time.Duration

	mu    sync.Mutex
	begun []int // through how many routers
	at    []time.Time
}

// dial makes a connection on it, the first packet of one that got no answer being
// sent again after a second, as systems do.
func (w *way) dial(ctx context.Context, ttl int) (net.Conn, error) {
	w.mu.Lock()
	n := 0
	for _, t := range w.begun {
		if t == ttl {
			n++
		}
	}
	w.begun, w.at = append(w.begun, ttl), append(w.at, time.Now())
	there := ttl >= w.far
	w.mu.Unlock()
	takes := w.trip
	if w.late != nil {
		takes += w.late(ttl, n)
	}
	if w.lost != nil && w.lost(ttl, n) {
		takes += time.Second
	}
	if !there && !w.says {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	select {
	case <-time.After(takes):
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if !there {
		return nil, syscall.EHOSTUNREACH
	}
	near, far := net.Pipe()
	far.Close()
	return near, nil
}

func (w *way) count() int { w.mu.Lock(); defer w.mu.Unlock(); return len(w.begun) }

// moves has the server be far routers away from now on.
func (w *way) moves(far int) { w.mu.Lock(); defer w.mu.Unlock(); w.far = far }

// How far a server is comes out right though what goes through just enough routers
// is lost, or comes behind what goes through more, as on a line that something else
// fills: the time given to each round is waited out. In v0.89.0 the first few that
// were made were enough, and each of these came out too far.
func TestHowFarAServerIs(t *testing.T) {
	const trip = 100 * time.Millisecond
	first := func(ttls ...int) func(ttl, n int) bool {
		return func(ttl, n int) bool { return n == 0 && slices.Contains(ttls, ttl) }
	}
	for _, tc := range []struct {
		name string
		way  *way
		want int
		// most is how long it takes at the most, and conns how many connections.
		most  time.Duration
		conns int
	}{
		{"quiet routers", &way{far: 13, trip: trip}, 13, time.Second, 15},
		{"routers that tell", &way{far: 13, trip: trip, says: true}, 13, 2 * trip, 15},
		{"at a step", &way{far: 12, trip: trip}, 12, time.Second, 15},
		{"right behind one", &way{far: 9, trip: trip}, 9, time.Second, 15},
		{"near", &way{far: 3, trip: trip}, 3, trip + 500*time.Millisecond, 13},
		{"next door", &way{far: 1, trip: trip}, 1, 2 * trip, 13},
		{"far", &way{far: 27, trip: trip}, 27, 2 * time.Second, 26},
		{"far, and routers that tell", &way{far: 27, trip: trip, says: true}, 27, 3 * trip, 20},
		{"the step that is enough lost", &way{far: 13, trip: trip, lost: first(16)}, 13, 1500 * time.Millisecond, 24},
		{"and once more", &way{far: 13, trip: trip, lost: func(ttl, n int) bool { return ttl == 16 && n < 2 }}, 13, 1500 * time.Millisecond, 24},
		{"two of them", &way{far: 13, trip: trip, lost: first(16, 20)}, 13, 2 * time.Second, 33},
		{"all of them together", &way{far: 13, trip: trip, lost: first(steps...)}, 13, 2 * time.Second, 22},
		{"some between the two lost, once", &way{far: 13, trip: trip, lost: first(13, 14, 15)}, 13, time.Second, 15},
		{"those that are just enough late", &way{far: 13, trip: trip, late: func(ttl, _ int) time.Duration {
			if ttl < 24 {
				return 300 * time.Millisecond
			}
			return 0
		}}, 13, 1500 * time.Millisecond, 15},
		{"a slow line", &way{far: 13, trip: 600 * time.Millisecond, late: func(ttl, _ int) time.Duration {
			return time.Duration(30-ttl) * 25 * time.Millisecond
		}}, 13, 4 * time.Second, 22},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				began := time.Now()
				far, err := reach(tc.way.dial).distance(t.Context(), trip)
				if far != tc.want || err != nil {
					t.Errorf("%d, %v; want %d", far, err, tc.want)
				}
				if took := time.Since(began); took > tc.most {
					t.Errorf("it took %v, and not %v at the most", took, tc.most)
				}
				if n := tc.way.count(); n != tc.conns {
					t.Errorf("%d connections, and not %d: %v", n, tc.conns, tc.way.begun)
				}
			})
		})
	}
}

// A server that no connection comes to through the most routers there are is not
// told of; nor is one where all goes silent after the first round. It ends with its
// context.
func TestHowFarIsNotKnown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		w := &way{far: farthest + 1, trip: 100 * time.Millisecond}
		if far, err := reach(w.dial).distance(t.Context(), w.trip); !errors.Is(err, errTooFar) {
			t.Errorf("%d, %v", far, err)
		}
		w = &way{far: 13, trip: 100 * time.Millisecond}
		first := w.dial
		if far, err := reach(func(ctx context.Context, ttl int) (net.Conn, error) {
			if w.count() >= len(steps) {
				ttl = 0
			}
			return first(ctx, ttl)
		}).distance(t.Context(), w.trip); !errors.Is(err, errTooFar) {
			t.Errorf("all went silent, and it is %d, %v", far, err)
		}
		if n := w.count(); n > len(steps)+roundsLost*9 {
			t.Errorf("%d connections for it", n)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		began := time.Now()
		k := NewKnown(Kept{}, nil, nil)
		if _, err := k.ttl(ctx, w.dial, netip.MustParseAddr("203.0.113.7"), 0); !errors.Is(err, context.DeadlineExceeded) || time.Since(began) > 60*time.Millisecond {
			t.Errorf("%v after %v", err, time.Since(began))
		}
		if len(k.full) > 0 {
			t.Error("it is still being measured")
		}
	})
}

// What was not waited for is not taken for what did not come: a measuring that is
// called off, as where another address answered, says nothing, whenever that is.
func TestAMeasuringCalledOff(t *testing.T) {
	near, other := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("192.0.2.7")
	for after := 10 * time.Millisecond; after < time.Second; after += 10 * time.Millisecond {
		synctest.Test(t, func(t *testing.T) {
			// Those that are just enough come last.
			w := &way{far: 13, trip: 100 * time.Millisecond, late: func(ttl, _ int) time.Duration { return time.Duration(24-ttl) * 30 * time.Millisecond }}
			k := NewKnown(Kept{}, nil, nil)
			ctx, cancel := context.WithTimeout(t.Context(), after)
			defer cancel()
			if ttl, err := k.ttl(ctx, w.dial, near, w.trip); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("called off after %v: %d, %v", after, ttl, err)
			}
			// Nor of one that is compared with it: that is nearer, and what shows it late.
			k.kept.Roads[roadOf(near)] = Road{Far: 16, At: time.Now(), Less: lessFirst}
			ctx, cancel = context.WithTimeout(t.Context(), min(after, 400*time.Millisecond))
			defer cancel()
			if ttl, err := k.ttl(ctx, w.dial, other, w.trip); err == nil {
				t.Errorf("compared, and called off after %v: %d", after, ttl)
			}
			if len(k.kept.Roads) != 1 {
				t.Errorf("called off after %v, it is kept: %v", after, k.kept.Roads)
			}
		})
	}
}
