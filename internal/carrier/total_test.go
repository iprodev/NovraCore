// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"math/rand/v2"
	"testing"
	"time"
)

// totalLine is a line for the total in simulated time: it passes up to
// limit queries a second (0: any), drops the rest, and loses each that
// passes, either way, with loss.
type totalLine struct {
	limit  float64
	loss   float64
	rng    *rand.Rand
	tokens float64
	at     time.Time
	// bySecond: the limit is of each second as the clock counts them,
	// with no bucket: as the bench's line (C2).
	bySecond bool
	second   time.Time
	count    int
	// empty: the answers bring none of the tunnel's packets.
	empty bool
	// soft: over soft queries a second it loses more of them all, steep of them for each.
	soft, steep float64
	sent        []time.Time // in the last second
}

func (l *totalLine) passes(now time.Time) bool {
	if l.steep > 0 {
		l.sent = append(l.sent, now)
		for now.Sub(l.sent[0]) >= time.Second {
			l.sent = l.sent[1:]
		}
		if l.rng.Float64() < (float64(len(l.sent))-l.soft)*l.steep {
			return false
		}
	}
	if l.bySecond {
		if s := now.Truncate(time.Second); !s.Equal(l.second) {
			l.second, l.count = s, 0
		}
		l.count++
		if float64(l.count) > l.limit {
			return false
		}
		return l.rng.Float64() >= l.loss && l.rng.Float64() >= l.loss
	}
	if l.limit > 0 {
		if !l.at.IsZero() {
			l.tokens = min(l.limit, l.tokens+now.Sub(l.at).Seconds()*l.limit)
		} else {
			l.tokens = l.limit
		}
		l.at = now
		if l.tokens < 1 {
			return false
		}
		l.tokens--
	}
	return l.rng.Float64() >= l.loss && l.rng.Float64() >= l.loss
}

// runTotal asks the total for demand queries a second over the line for
// d, from start, and calls each second with the limit then and how many
// queries the line dropped that second.
func runTotal(t *total, line *totalLine, demand float64, start time.Time, d time.Duration, each func(at time.Duration, limit float64, trying bool, dropped int)) {
	const step = 10 * time.Millisecond
	owed, dropped := 0.0, 0
	for at := time.Duration(0); at < d; at += step {
		now := start.Add(at)
		owed += demand * step.Seconds()
		for owed >= 1 {
			owed--
			if t.wait(now, 1, true) > 0 {
				continue
			}
			t.take(now, 1)
			t.sentAt(now)
			if line.bySecond {
				if s := now.Truncate(time.Second); s.Equal(line.second) && float64(line.count+1) > line.limit {
					dropped++
				}
			} else if line.limit > 0 && line.tokens < 1 && !line.at.IsZero() && line.tokens+now.Sub(line.at).Seconds()*line.limit < 1 {
				dropped++
			}
			if line.passes(now) {
				t.answeredAt(now, now.Add(300*time.Millisecond), !line.empty)
			}
		}
		if at%(500*time.Millisecond) == 0 {
			t.tick(now, false, 300*time.Millisecond)
		}
		if at%time.Second == 0 {
			t.mu.Lock()
			limit, trying := t.limit, t.trying || t.lowering
			t.mu.Unlock()
			each(at, limit, trying, dropped)
			dropped = 0
		}
	}
}

// TestTotalFindsTheLinesLimit: under a line that drops what is over 60 a
// second, the total settles about it, between its steps higher, and is
// never over it by a fifth for 20 s.
func TestTotalFindsTheLinesLimit(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		start := time.Unix(1e9, 0)
		tot := newTotal(nil, start)
		line := &totalLine{limit: 60, loss: 0.15, rng: rand.New(rand.NewPCG(seed, 1))}
		over, longest := 0, 0
		var last float64
		runTotal(tot, line, 500, start, 10*time.Minute, func(at time.Duration, limit float64, trying bool, dropped int) {
			if float64(dropped) > line.limit/5 {
				over++
			} else {
				over = 0
			}
			longest = max(longest, over)
			if !trying {
				last = limit
			}
		})
		if longest >= 20 {
			t.Errorf("seed %d: over the line's limit by a fifth for %d s in a row", seed, longest)
		}
		if last > 1.2*line.limit || last < 0.6*line.limit {
			t.Errorf("seed %d: settled at %.0f a second, the line's limit 60", seed, last)
		}
	}
}

// TestTotalUnderALineThatCountsEachSecond: a line that lets 80 queries
// through in each second, drops the rest and blocks all when it had to
// drop some in each of 20 seconds in a row, losing nothing else: the total
// never makes it block, the steps it tries over the limit last under 20 s.
func TestTotalUnderALineThatCountsEachSecond(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		start := time.Unix(1e9, 0)
		tot := newTotal(nil, start)
		line := &totalLine{limit: 80, bySecond: true, rng: rand.New(rand.NewPCG(seed, 3))}
		over, longest := 0, 0
		var last float64
		runTotal(tot, line, 500, start, 10*time.Minute, func(_ time.Duration, limit float64, trying bool, dropped int) {
			if dropped > 0 {
				over++
			} else {
				over = 0
			}
			longest = max(longest, over)
			if !trying {
				last = limit
			}
		})
		if longest >= 20 {
			t.Errorf("seed %d: the line dropped queries in %d seconds in a row", seed, longest)
		}
		if last > 80 || last < 48 {
			t.Errorf("seed %d: settled at %.0f a second, the line's limit 80", seed, last)
		}
	}
}

// TestTotalIsNotHeldBackByRandomLoss: with no limit on the line, 30% loss
// either way never takes the total down from a step it has kept, and it
// grows to what is asked.
func TestTotalIsNotHeldBackByRandomLoss(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		start := time.Unix(1e9, 0)
		tot := newTotal(nil, start)
		line := &totalLine{loss: 0.3, rng: rand.New(rand.NewPCG(seed, 2))}
		prev, fell := 0.0, false
		var last float64
		runTotal(tot, line, 400, start, 5*time.Minute, func(_ time.Duration, limit float64, trying bool, _ int) {
			if !trying {
				fell = fell || limit < prev
				prev = limit
			}
			last = limit
		})
		if fell {
			t.Errorf("seed %d: the total fell under 30%% random loss", seed)
		}
		if last < 300 {
			t.Errorf("seed %d: the total reached only %.0f in 5 minutes, asked for 400", seed, last)
		}
	}
}

// TestEmptyAnswersDoNotRaiseTheTotal: answers that bring none of the
// tunnel's packets are no sign that the way carries more, however many
// come: no step higher is tried on them, and one under way when they come
// so is not kept. Once they bring packets again, it grows.
func TestEmptyAnswersDoNotRaiseTheTotal(t *testing.T) {
	for seed := uint64(1); seed <= 20; seed++ {
		start := time.Unix(1e9, 0)
		tot := newTotal(nil, start)
		line := &totalLine{loss: 0.1, empty: true, rng: rand.New(rand.NewPCG(seed, 4))}
		highest := 0.0
		most := func(_ time.Duration, limit float64, _ bool, _ int) { highest = max(highest, limit) }
		runTotal(tot, line, 400, start, 3*time.Minute, most)
		if highest > totalStart {
			t.Errorf("seed %d: on empty answers the total rose to %.0f", seed, highest)
		}
		line.empty = false
		runTotal(tot, line, 400, start.Add(3*time.Minute), 2*time.Minute, most)
		if highest < 1.5*totalStart {
			t.Errorf("seed %d: answers that carry took the total only to %.0f", seed, highest)
		}
		// Empty from now on: the step under way is not kept, and none
		// is tried after it.
		at := start.Add(5 * time.Minute)
		tot.mu.Lock()
		kept := tot.limit
		if tot.trying {
			kept = tot.base.limit
		}
		tot.mu.Unlock()
		line.empty = true
		var last float64
		runTotal(tot, line, 400, at, 2*time.Minute, func(_ time.Duration, limit float64, _ bool, _ int) { last = limit })
		if last > kept*totalStep {
			t.Errorf("seed %d: with the answers empty the total went on from %.0f to %.0f", seed, kept, last)
		}
	}
}

// TestTotalOnAStall: a stall halves the total once; one that lasts as long
// as the DNS way's life notes the rate it was asked at, and the total
// starts under it next time on the network.
func TestTotalOnAStall(t *testing.T) {
	start := time.Unix(1e9, 0)
	tot := newTotal(nil, start)
	for i := 0; i < 100; i++ {
		now := start.Add(time.Duration(i) * 100 * time.Millisecond)
		for range 5 {
			tot.sentAt(now)
		}
	}
	at := start.Add(10 * time.Second)
	stalled := func(tot *total, from, to time.Duration) {
		for d := from; d <= to; d += 500 * time.Millisecond {
			tot.tick(at.Add(d), true, time.Second)
		}
	}
	stalled(tot, 0, 30*time.Second)
	if got := tot.stats(at).Limit; got != totalStart/2 {
		t.Errorf("after a stall the total is %.0f, want %d", got, totalStart/2)
	}
	if n, ok := tot.diedNote(); ok {
		t.Errorf("a stall of 30 s, which the way outlives, is noted as its end: %v", n)
	}
	stalled(tot, 30*time.Second, diedAfter)
	n, ok := tot.diedNote()
	if !ok || n.Rate < 40 || n.Rate > 50 {
		t.Fatalf("the rate the way died at is noted as %v, %v; want about 45", n, ok)
	}
	next := newTotal(map[string]BanNote{DiedNote: n}, at.Add(time.Hour))
	if got := next.stats(at).Limit; got != diedStart*n.Rate {
		t.Errorf("next time the total starts at %.1f, want %.1f", got, diedStart*n.Rate)
	}
	if got := newTotal(map[string]BanNote{DiedNote: n}, at.Add(BanStale+time.Hour)).stats(at).Limit; got != totalStart {
		t.Errorf("a stale note still holds the total at %.1f", got)
	}

	// A stall while it was asked little says nothing of the line: the
	// total stays, and nothing is noted.
	idle := newTotal(nil, start)
	for i := 0; i < 100; i++ {
		idle.sentAt(start.Add(time.Duration(i) * 100 * time.Millisecond))
	}
	stalled(idle, 0, diedAfter+5*time.Second)
	if got := idle.stats(at).Limit; got != totalStart {
		t.Errorf("a stall at 10 a second, under the budget, took it to %.0f", got)
	}
	if n, ok := idle.diedNote(); ok {
		t.Errorf("a stall at a rate well under the budget was noted: %v", n)
	}
}

// TestShareFell: a step 5% over a line's limit that loses nothing else is
// seen; the same under 30% loss either way, which chance hides, is not
// taken for one; nor is chance alone.
func TestShareFell(t *testing.T) {
	for _, tc := range []struct {
		name       string
		base, step totalMeasured
		want       bool
	}{
		{"84 over a limit of 80, nothing else lost", totalMeasured{67, 67, 67, 0}, totalMeasured{84, 84, 80, 0}, true},
		{"under the limit, nothing lost", totalMeasured{67, 67, 67, 0}, totalMeasured{84, 84, 84, 0}, false},
		{"30% lost either way, chance", totalMeasured{60, 60, 29.4, 0}, totalMeasured{75, 75, 35.3, 0}, false},
		{"30% lost either way, all of the step dropped", totalMeasured{60, 60, 29.4, 0}, totalMeasured{75, 75, 29.4, 0}, true},
	} {
		if got := shareFell(tc.base, tc.step); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// TestTotalUnderAStricterLine: a line that lets 80 queries through in each
// second, drops the rest and blocks all when it had to drop some in half
// the seconds of any twenty, losing some of the rest at random besides:
// the total's steps over the limit are short enough, and few enough in a
// row, that it never does, and it settles under the limit.
func TestTotalUnderAStricterLine(t *testing.T) {
	for _, loss := range []float64{0, 0.02, 0.05, 0.1} {
		for seed := uint64(1); seed <= 60; seed++ {
			start := time.Unix(1e9, 0)
			tot := newTotal(nil, start)
			line := &totalLine{limit: 80, loss: loss, bySecond: true, rng: rand.New(rand.NewPCG(seed, 4))}
			var window [20]bool
			most, i := 0, 0
			var last float64
			runTotal(tot, line, 500, start, 10*time.Minute, func(_ time.Duration, limit float64, trying bool, dropped int) {
				window[i%len(window)] = dropped > 0
				i++
				n := 0
				for _, d := range window {
					if d {
						n++
					}
				}
				most = max(most, n)
				if !trying {
					last = limit
				}
			})
			if most >= 10 {
				t.Errorf("loss %.0f%%, seed %d: the line dropped queries in %d seconds of twenty", loss*100, seed, most)
			}
			if last > 80 || last < 48 {
				t.Errorf("loss %.0f%%, seed %d: settled at %.0f a second, the line's limit 80", loss*100, seed, last)
			}
		}
	}
}

// TestTotalRisesOnAGoodLine: on a line that limits nothing, asked for 400
// a second, the total asks at 360 or more, and stays there, in 80 s from
// its start at 50.
func TestTotalRisesOnAGoodLine(t *testing.T) {
	for _, loss := range []float64{0, 0.05} {
		start := time.Unix(1e9, 0)
		tot := newTotal(nil, start)
		line := &totalLine{loss: loss, rng: rand.New(rand.NewPCG(1, 9))}
		at := -1.0
		runTotal(tot, line, 400, start, 3*time.Minute, func(when time.Duration, limit float64, trying bool, _ int) {
			if at < 0 && !trying && limit >= 360 {
				at = when.Seconds()
			}
		})
		if at < 0 || at > 80 {
			t.Errorf("loss %.0f%%: asked at 360 a second from %.0f s, want within 80", loss*100, at)
		}
	}
}

// A line that loses more the more it is asked, a little with each step: the total is not to end
// where two in five are lost for a few answers more, nor far under where the most come.
func TestTheTotalIsNoHigherThanItIsGoodFor(t *testing.T) {
	for seed := range uint64(6) {
		tot, line := newTotal(nil, time.Time{}), &totalLine{soft: 43, steep: 0.0055, rng: rand.New(rand.NewPCG(seed, 1))}
		sum, n, most := 0.0, 0, 0.0
		runTotal(tot, line, 300, time.Unix(1000, 0), 10*time.Minute, func(at time.Duration, limit float64, trying bool, _ int) {
			if at > 2*time.Minute {
				sum, n, most = sum+limit, n+1, max(most, limit)
			}
		})
		t.Logf("seed %d: %.0f queries a second on average, %.0f at the most, %.0f in the end", seed, sum/float64(n), most, tot.limit)
		if mid := sum / float64(n); mid < 50 || mid > 95 {
			t.Errorf("seed %d: %.0f queries a second", seed, mid)
		}
	}
}
