// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"bytes"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// sizedLine has a Sizer's packets go over a line, so many to each flow, and returns what loses them.
type sizedLine struct {
	r    *rand.Rand
	flow int // packets to each
	// lost reports whether a packet of so many bytes is lost, on a flow that had at its beginning of
	// what r gives; trip is how long its answer takes then.
	lost func(bytes int, of float64) bool
	trip func(n int) time.Duration
	told int
}

// send has n full packets go, ten at a time, and returns how many of each size did.
func (l *sizedLine) send(z *Sizer, next *int, n int) map[int]int {
	sent, of := map[int]int{}, 0.0
	for i := 0; i < n; i += 10 {
		var all []int
		for k := range 10 {
			if (i+k)%l.flow == 0 {
				of = l.r.Float64()
			}
			size := *next
			sent[size]++
			z.Sent(size)
			if k%3 == 0 {
				z.Sent(70) // and a small one, which arrives
				z.Fared(70, false)
			}
			if l.lost(size, of) {
				all = append(all, -size)
			} else {
				all = append(all, size)
			}
		}
		for _, size := range all {
			z.Fared(max(size, -size), size < 0)
		}
		z.Told(l.trip(l.told))
		l.told++
		time.Sleep(20 * time.Millisecond)
	}
	return sent
}

func TestSmallerPacketsWhereLargeOnesAreLost(t *testing.T) {
	flowsLose := func(over int) func(int, float64) bool {
		return func(bytes int, of float64) bool { return bytes > over && of < 0.45 }
	}
	each := rand.New(rand.NewPCG(1, 2))
	usual := func(int) time.Duration { return 140 * time.Millisecond }
	for _, tc := range []struct {
		name  string
		flow  int
		lost  func(bytes int, of float64) bool
		trip  func(n int) time.Duration // of the n'th answer
		want  int
		least float64 // in how many of a hundred connections it is found at the least
	}{
		{"nothing is lost", 12, flowsLose(1200), usual, 1200, 100},
		{"flows lose what has more than 1100", 12, flowsLose(1100), usual, 1000, 99},
		{"and few packets go on each", 5, flowsLose(1100), usual, 1000, 99},
		{"and many", 60, flowsLose(1100), usual, 1000, 95},
		{"more than 900", 12, flowsLose(900), usual, 800, 97},
		{"more than 600", 12, flowsLose(600), usual, 1200, 90},
		{"each packet of more than 1100 by itself", 12, func(bytes int, _ float64) bool { return bytes > 1100 && each.Float64() < 0.45 }, usual, 1000, 99},
		{"three in ten whatever they have", 12, func(int, float64) bool { return each.Float64() < 0.3 }, usual, 1200, 96},
		{"one in ten", 12, func(int, float64) bool { return each.Float64() < 0.1 }, usual, 1200, 99},
		{"flows that are dead", 12, func(_ int, of float64) bool { return of < 0.45 }, usual, 1200, 90},
		{"just so many bytes get through", 12, func() func(int, float64) bool {
			room := 0.0
			return func(bytes int, _ float64) bool { // in the time that it took to send as many
				room = min(room+0.6*float64(bytes), 2500)
				if room < float64(bytes) {
					return true
				}
				room -= float64(bytes)
				return false
			}
		}(), usual, 1200, 99},
		{"the line is full", 12, flowsLose(1100), func(n int) time.Duration {
			if n == 0 {
				return 140 * time.Millisecond
			}
			return 300 * time.Millisecond
		}, 1200, 99},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				right, packets := 0, 0
				for seed := range 100 {
					next := PacketMost
					s := NewSizes(Sized{}, nil, nil)
					z := s.For(next, next, func(size int) { next = size })
					l := &sizedLine{r: rand.New(rand.NewPCG(uint64(seed), 7)), flow: tc.flow, lost: tc.lost, trip: tc.trip}
					found := 0
					for i := range 100 {
						was := z.size
						if l.send(z, &next, 50); z.size != was {
							found = 50 * (i + 1)
						}
					}
					if s.Size() == tc.want {
						right++
						packets += found
					}
				}
				t.Logf("%d of 100, after %d packets", right, packets/max(right, 1))
				if float64(right) < tc.least {
					t.Errorf("%d of 100 connections came to %d bytes", right, tc.want)
				}
			})
		})
	}
}

// What was found stands for a day, for the network and the way, and is said; the next connection begins
// with it, its first packets too once the server said that it takes them.
func TestSizesAreKept(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var said bytes.Buffer
		var kept atomic.Int32
		s := NewSizes(Sized{}, slog.New(slog.NewTextHandler(&said, nil)), func() { kept.Add(1) })
		next := PacketMost
		z := s.For(next, next, func(size int) { next = size })
		l := &sizedLine{r: rand.New(rand.NewPCG(3, 4)), flow: 5, lost: func(bytes int, of float64) bool { return bytes > 1100 && of < 0.45 }, trip: func(int) time.Duration { return 100 * time.Millisecond }}
		l.send(z, &next, 2000)
		if size, first := s.Size(), s.First(false); size != 1000 || first != 1000 || next != 1000 || s.First(true) != PacketMost {
			t.Fatalf("%d bytes, the first %d; the next has %d", size, first, next)
		}
		for _, want := range []string{"bytes=1000", "lost=0.0%", "larger=1200", "larger lost\"="} {
			if !strings.Contains(said.String(), want) {
				t.Errorf("%q is not in what is said:\n%s", want, said.String())
			}
		}
		// Another connection of the way, that began before: it goes by that too.
		other := PacketMost
		o := s.For(other, other, func(size int) { other = size })
		l.lost = func(int, float64) bool { return false }
		l.send(o, &other, 40)
		if other != 1000 {
			t.Errorf("the other connection's have %d", other)
		}
		s.Takes(true)
		synctest.Wait()
		if k := kept.Load(); k != 2 {
			t.Errorf("it was kept %d times", k)
		}
		said.Reset()
		again := NewSizes(s.Learned(), slog.New(slog.NewTextHandler(&said, nil)), nil)
		if size, first := again.Size(), again.First(false); size != 1000 || first != 1000 || again.First(true) != PacketMost || strings.Count(said.String(), "bytes=1000") != 1 {
			t.Errorf("by the next run %d bytes, the first %d:\n%s", size, first, said.String())
		}
		time.Sleep(learnedFor)
		if size, first := again.Size(), again.First(false); size != PacketMost || first != PacketMost || !again.Learned().Stale(time.Now()) {
			t.Errorf("a day later %d bytes, the first %d", size, first)
		}
		// A server of before takes none that are smaller, whatever was found.
		s.Takes(false)
		for _, s := range []*Sizes{s, NewSizes(Sized{Size: 800, At: time.Now()}, nil, nil)} {
			if s.First(false) != PacketMost || s.First(true) != PacketMost {
				t.Errorf("%d bytes, the first %d, or %d", s.Size(), s.First(false), s.First(true))
			}
		}
	})
	// Of one that is not known yet it is tried where another is not answered.
	if s := NewSizes(Sized{}, nil, nil); s.First(false) != PacketMost || s.First(true) != PacketLeast {
		t.Errorf("the first %d, or %d", s.First(false), s.First(true))
	}
	var none *Sizes
	if none.Size() != PacketMost || none.First(true) != PacketMost || none.For(PacketMost, PacketMost, nil) != nil {
		t.Error("where nothing is learned packets are not as large as they are to begin with")
	}
	none.Takes(true)
}

// Where two in ten are lost, whatever they have, smaller ones are tried now and then, and less and less
// often.
func TestSmallerPacketsAreTriedNowAndThen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var said bytes.Buffer
		s := NewSizes(Sized{}, slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelDebug})), nil)
		next := PacketMost
		z := s.For(next, next, func(size int) { next = size })
		r := rand.New(rand.NewPCG(5, 6))
		l := &sizedLine{r: r, flow: 12, lost: func(int, float64) bool { return r.Float64() < 0.2 }, trip: func(int) time.Duration { return 100 * time.Millisecond }}
		sent := l.send(z, &next, 100_000) // in 200 s
		if tries := strings.Count(said.String(), "are tried beside them"); tries == 0 || tries > 8 || s.Size() != PacketMost || sent[PacketMost] < 98_000 {
			t.Errorf("%d tries; %v; %d bytes", tries, sent, s.Size())
		}
	})
}
