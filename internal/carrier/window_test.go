// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"container/heap"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// line is a line a window is tried on: so many answers a second get through it, which wait
// for each other in a queue of so many; it loses some by chance; and it may drop what is
// over so many queries a second.
type line struct {
	trip   time.Duration
	rate   float64 // answers a second; 0: as many as come
	queue  int
	loss   float64
	police float64
	jitter time.Duration // how much longer than trip one takes on average
}

type happening struct {
	at   time.Time
	sent time.Time
	lost bool
}

type happenings []happening

func (h happenings) Len() int           { return len(h) }
func (h happenings) Less(i, j int) bool { return h[i].at.Before(h[j].at) }
func (h happenings) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *happenings) Push(x any)        { *h = append(*h, x.(happening)) }
func (h *happenings) Pop() any {
	old := *h
	x := old[len(old)-1]
	*h = old[:len(old)-1]
	return x
}

// tried runs a window on l for so long, with always one more query to ask, or need a second,
// and says how many answers a second came in its last two thirds, what share of the queries
// was lost there, and how long the answers waited on average.
func (l line) tried(w *window, r *rand.Rand, start time.Time, lasts time.Duration, need float64) (rate, lost float64, waited time.Duration) {
	var events happenings
	now, end, from := start, start.Add(lasts), start.Add(lasts/3)
	free := start // when the line has sent all that waits
	last := start // when the last answer comes: none comes before one asked for earlier
	later, drawn := time.Duration(0), time.Time{}
	out := 0
	tokens, filled := l.police/4, start
	asked := 0.0
	var came, gone int
	var waits time.Duration
	for {
		for {
			if need > 0 && asked >= need*now.Sub(start).Seconds()+1 {
				break
			}
			if out >= w.room() {
				w.filled()
				break
			}
			out++
			asked++
			e := happening{sent: now, at: now.Add(l.trip)}
			switch {
			case r.Float64() < l.loss:
				e.lost = true
			case l.police > 0:
				tokens = min(l.police/4, tokens+now.Sub(filled).Seconds()*l.police)
				filled = now
				if tokens < 1 {
					e.lost = true
				} else {
					tokens--
				}
			}
			if !e.lost && l.rate > 0 {
				if free.Before(now) {
					free = now
				}
				each := time.Duration(float64(time.Second) / l.rate)
				if free.Sub(now) > time.Duration(l.queue)*each {
					e.lost = true
				} else {
					free = free.Add(each)
					e.at = free.Add(l.trip)
				}
			}
			if !e.lost && l.jitter > 0 {
				if now.Sub(drawn) >= 20*time.Millisecond {
					later, drawn = time.Duration(r.ExpFloat64()*float64(l.jitter)), now
				}
				if e.at = e.at.Add(later); e.at.Before(last) {
					e.at = last
				}
				last = e.at
			}
			if e.lost {
				// Known once those asked right after it are answered, and a little later.
				e.at = now
				if l.rate > 0 && free.After(now) {
					e.at = free
				}
				e.at = e.at.Add(l.trip + l.trip/4 + 20*time.Millisecond)
			}
			heap.Push(&events, e)
		}
		if len(events) == 0 || need > 0 && events[0].at.Sub(now) > 5*time.Millisecond {
			now = now.Add(5 * time.Millisecond)
		} else {
			e := heap.Pop(&events).(happening)
			now = e.at
			out--
			if e.lost {
				w.lost(e.sent)
			} else {
				w.came(now, e.sent, 0, true)
			}
			if now.After(from) {
				if e.lost {
					gone++
				} else {
					came++
					waits += now.Sub(e.sent) - l.trip
				}
			}
		}
		if !now.Before(end) {
			break
		}
	}
	if came == 0 {
		return 0, 1, 0
	}
	return float64(came) / end.Sub(from).Seconds(), float64(gone) / float64(came+gone), waits / time.Duration(came)
}

// The window finds what each line carries: most of it is used, little more is lost than the
// line loses by itself, and the answers do not come to wait long.
func TestTheWindowFindsWhatTheLineCarries(t *testing.T) {
	for _, l := range []line{
		{trip: 140 * time.Millisecond, rate: 480, queue: 150},
		{trip: 140 * time.Millisecond, rate: 1300, queue: 400},
		{trip: 60 * time.Millisecond, rate: 1000, queue: 100},
		{trip: 300 * time.Millisecond, rate: 400, queue: 200},
		{trip: 140 * time.Millisecond, rate: 60, queue: 100},              // half a megabit
		{trip: 140 * time.Millisecond, rate: 480, queue: 30},              // little waits in it
		{trip: 140 * time.Millisecond, rate: 480, queue: 150, loss: 0.05}, // it loses by chance
		{trip: 200 * time.Millisecond, rate: 300, queue: 100, loss: 0.15},
		{trip: 140 * time.Millisecond, police: 200}, // it drops what is over
		{trip: 140 * time.Millisecond, police: 60},
		{trip: 100 * time.Millisecond, police: 400, loss: 0.03},
		{trip: 140 * time.Millisecond, loss: 0.08},                                           // more than is ever asked for
		{trip: 100 * time.Millisecond, rate: 700, queue: 300, jitter: 20 * time.Millisecond}, // a phone's
		{trip: 80 * time.Millisecond, rate: 500, queue: 200, jitter: 40 * time.Millisecond, loss: 0.02},
	} {
		name := fmt.Sprintf("%v, %.0f a second, %d wait, %.0f %% lost, %.0f let, %v late", l.trip, l.rate, l.queue, 100*l.loss, l.police, l.jitter)
		t.Run(name, func(t *testing.T) {
			carries := l.rate
			if l.police > 0 {
				carries = l.police
			}
			if carries == 0 {
				carries = 1e6
			}
			// No more than the window at its widest brings.
			carries = min(carries, windowMost/l.trip.Seconds()) * (1 - l.loss/2)
			var rate, lost float64
			var waited time.Duration
			const runs = 8
			for seed := range uint64(runs) {
				r, p, d := l.tried(newWindow(), rand.New(rand.NewPCG(seed, 1)), time.Unix(1e9, 0), 30*time.Second, 0)
				rate, lost, waited = rate+r/runs, lost+p/runs, waited+d/runs
			}
			t.Logf("%.0f answers a second of %.0f, %.1f %% lost, waited %v", rate, carries, 100*lost, waited.Round(time.Millisecond))
			if rate < 0.85*carries {
				t.Errorf("%.0f answers a second, of the %.0f the line carries", rate, carries)
			}
			if lost > l.loss+0.12 {
				t.Errorf("%.1f %% of the queries were lost", 100*lost)
			}
			if waited > 120*time.Millisecond+l.trip/4 {
				t.Errorf("the answers waited %v", waited)
			}
		})
	}
}

// It is there soon: a line that carries much is used within a second and a half; one that
// loses some by chance, however that falls, within three, and never but for a moment is it
// narrow after.
func TestTheWindowIsWideSoon(t *testing.T) {
	l := line{trip: 140 * time.Millisecond, rate: 480, queue: 150}
	w := newWindow()
	l.tried(w, rand.New(rand.NewPCG(1, 1)), time.Unix(1e9, 0), 1500*time.Millisecond, 0)
	if w.room() < 60 {
		t.Errorf("after a second and a half it is %d", w.room())
	}
	narrow, late := 0, 0
	const runs, looks = 200, 27
	for seed := range uint64(runs) {
		l := line{trip: 140 * time.Millisecond, loss: 0.08}
		w, r, at := newWindow(), rand.New(rand.NewPCG(seed, 2)), time.Unix(1e9, 0)
		l.tried(w, r, at, 3*time.Second, 0)
		at = at.Add(3 * time.Second)
		if w.room() < 60 {
			late++
		}
		for range looks {
			l.tried(w, r, at, time.Second, 0)
			if at = at.Add(time.Second); w.room() < 60 {
				narrow++
			}
		}
	}
	t.Logf("after three seconds %d of %d are narrow, and later %d of %d looks find one", late, runs, narrow, runs*looks)
	if late > runs/20 || narrow > runs*looks/100 {
		t.Errorf("after three seconds %d of %d are narrow, and later %d of %d looks find one", late, runs, narrow, runs*looks)
	}
}

// A query the server held for want of anything to send did not wait in the line.
func TestAHeldQueryIsNoneThatWaited(t *testing.T) {
	w, now := newWindow(), time.Unix(1e9, 0)
	for range 400 {
		w.filled()
		for range 8 {
			now = now.Add(20 * time.Millisecond)
			w.came(now, now.Add(-140*time.Millisecond), 0, true)
			w.came(now, now.Add(-900*time.Millisecond), 760*time.Millisecond, true)
		}
	}
	if w.room() < windowStart {
		t.Errorf("held back %d rounds, and room for %d", w.holds, w.room())
	}
}

// A session that asks for little says nothing of the line: the window stays as it is, and is
// there when more is asked for; and one narrowed by a bad while widens again.
func TestTheWindowWaitsAndComesBack(t *testing.T) {
	l := line{trip: 140 * time.Millisecond, rate: 480, queue: 150}
	const runs = 40
	quiet, narrow, slow := 0, 0, 0
	for seed := range uint64(runs) {
		w, r, at := newWindow(), rand.New(rand.NewPCG(seed, 3)), time.Unix(1e9, 0)
		l.tried(w, r, at, 5*time.Second, 0)
		wide := w.room()
		at = at.Add(5 * time.Second)
		l.tried(w, r, at, 60*time.Second, 5)
		if w.room() < wide*3/4 {
			quiet++
		}
		at = at.Add(60 * time.Second)
		bad := line{trip: 140 * time.Millisecond, police: 40}
		bad.tried(w, r, at, 20*time.Second, 0)
		if w.room() < 25 {
			narrow++
		}
		at = at.Add(20 * time.Second)
		if rate, _, _ := l.tried(w, r, at, 18*time.Second, 0); rate < 380 {
			slow++
		}
	}
	t.Logf("of %d, %d were narrower after a quiet minute, %d found that the line let little through, and %d were slow once it was good again", runs, quiet, narrow, slow)
	if quiet > 0 || narrow < runs*9/10 || slow > runs/10 {
		t.Errorf("of %d, %d were narrower after a quiet minute, %d found that the line let little through, and %d were slow once it was good again", runs, quiet, narrow, slow)
	}
}
