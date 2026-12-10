// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"context"
	"testing"
	"time"
)

// A search does not end with the first answer, which comes from the first
// asked of those that answer, but Settle after it, with the fastest answer
// that came by then; one that comes later is not waited for.
func TestTheFastestAnswerIsTaken(t *testing.T) {
	type answer struct {
		name string
		rtt  time.Duration
		ok   bool
	}
	probes := []answer{
		{"refused", 0, false},
		{"far", 400 * time.Millisecond, true},
		{"near", 60 * time.Millisecond, true},
		{"nearer", 20 * time.Millisecond, true},
		{"too late", time.Millisecond, true},
	}
	defer func(s time.Duration) { Settle = s }(Settle)
	Settle = 300 * time.Millisecond
	began := time.Now()
	got, ok := fastest(context.Background(), probes, func(ctx context.Context, a answer) (answer, bool) {
		wait := a.rtt
		if a.name == "too late" {
			wait = 2 * time.Second
		}
		select {
		case <-time.After(wait):
			return a, a.ok
		case <-ctx.Done():
			return a, false
		}
	}, func(a answer) time.Duration { return a.rtt })
	if !ok || got.name != "nearer" {
		t.Errorf("took %+v, %v", got, ok)
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("the search took %v", took)
	}

	// Nothing answers: false, once every probe has been given up.
	_, ok = fastest(context.Background(), probes[:1], func(ctx context.Context, a answer) (answer, bool) { return a, false }, func(a answer) time.Duration { return 0 })
	if ok {
		t.Error("an answer where none came")
	}
}
