// SPDX-License-Identifier: AGPL-3.0-or-later

package awake

import (
	"testing"
	"time"
	"unsafe"
)

var began = time.Now()

// at is a time as time.Now would say it of a machine that slept: own after the test began by its
// programs' clock, wall by that on the wall. No machine that tests run on sleeps: the reading of
// the first is put into the time itself (the second of its fields).
func at(t *testing.T, own, wall time.Duration) time.Time {
	t.Helper()
	now := began.Add(wall)
	*(*int64)(unsafe.Add(unsafe.Pointer(&now), 8)) += int64(own - wall)
	if now.Sub(began) != own || now.Round(0).Sub(began.Round(0)) != wall {
		t.Fatalf("this Go has its times otherwise: %v and %v, not %v and %v", now.Sub(began), now.Round(0).Sub(began.Round(0)), own, wall)
	}
	return now
}

const s = time.Second

func TestSlept(t *testing.T) {
	for _, tc := range []struct {
		what            string
		own, wall, want time.Duration
	}{
		{"awake", 40 * s, 40 * s, 0},
		{"asleep for a hundred seconds of them", 3 * s, 103 * s, 100 * s},
		{"the clock on the wall set right", 40 * s, 38 * s, -2 * s},
	} {
		if got := Slept(at(t, 10*s, 10*s), at(t, 10*s+tc.own, 10*s+tc.wall)); got != tc.want {
			t.Errorf("%s: slept for %v, want %v", tc.what, got, tc.want)
		}
	}
	// One that was read from somewhere, or made up, says nothing.
	if got := Slept(at(t, 0, 0).Round(0), at(t, 3*s, 103*s)); got != 0 {
		t.Errorf("by a time with no reading of the program's clock: %v", got)
	}
}

// reading is what both clocks say, in seconds.
type reading struct{ own, wall int }

func (r reading) on(t *testing.T) time.Time {
	t.Helper()
	return at(t, time.Duration(r.own)*s, time.Duration(r.wall)*s)
}

// What is silent on a connection is so for the machine's sleep where it slept since something
// last came, however late that was read; and not where something came since it woke.
func TestThrough(t *testing.T) {
	made := reading{10, 10}
	for _, tc := range []struct {
		what   string
		looked []reading // when it was looked at, before
		made   reading
		heard  reading
		now    reading
		want   time.Duration
	}{
		{"awake all the while", []reading{{10, 10}, {20, 20}}, made, reading{20, 20}, reading{60, 60}, 0},
		{"slept since", []reading{{10, 10}, {20, 20}}, made, reading{20, 20}, reading{22, 122}, 100 * s},
		{"slept since, never having looked", nil, made, reading{20, 20}, reading{22, 122}, 100 * s},
		{"and found out long after", []reading{{20, 20}, {22, 122}, {30, 130}, {60, 160}}, made, reading{20, 20}, reading{62, 162}, 100 * s},
		{"what had come before it slept read as it woke", []reading{{20, 20}}, made, reading{20, 120}, reading{21, 121}, 100 * s},
		{"and its silence found out long after", []reading{{20, 20}, {20, 120}, {40, 140}}, made, reading{20, 120}, reading{45, 145}, 100 * s},
		{"something came once it was awake", []reading{{20, 20}, {20, 120}}, made, reading{25, 125}, reading{60, 160}, 0},
		{"made since it woke", []reading{{20, 20}, {20, 120}}, reading{21, 121}, reading{21, 121}, reading{60, 160}, 0},
		{"slept before it was made alone", []reading{{5, 5}, {5, 105}}, reading{10, 110}, reading{20, 120}, reading{60, 160}, 0},
		{"for a few seconds alone, as when a clock is set right", []reading{{20, 20}}, made, reading{20, 20}, reading{24, 28}, 0},
		{"for a few seconds again and again", []reading{{20, 20}, {21, 25}, {22, 30}, {23, 35}}, made, reading{20, 20}, reading{24, 40}, 16 * s},
		{"twice, for longer the first time", []reading{{20, 20}, {21, 121}, {22, 132}}, made, reading{20, 20}, reading{23, 133}, 110 * s},
		{"the clock on the wall set back", []reading{{20, 20}}, made, reading{20, 20}, reading{30, -970}, 0},
	} {
		Pretend(0)
		seen.looked = time.Time{}
		for _, r := range tc.looked {
			Since(r.on(t))
		}
		if got := Through(tc.made.on(t), tc.heard.on(t), tc.now.on(t)); got != tc.want {
			t.Errorf("%s: slept for %v, want %v", tc.what, got, tc.want)
		}
	}
}

// Who asks a moment later than another, and with the time of before, changes nothing.
func TestSinceIsAskedByMany(t *testing.T) {
	Pretend(0)
	seen.looked = time.Time{}
	Since(at(t, 20*s, 20*s))
	woke, slept := Since(at(t, 21*s, 121*s))
	if slept != 100*s || !woke.Equal(at(t, 21*s, 121*s)) {
		t.Fatalf("woke at %v, having slept for %v", woke.Sub(began), slept)
	}
	if again, slept := Since(at(t, 20*s, 20*s)); !again.Equal(woke) || slept != 100*s {
		t.Errorf("asked with the time of before: woke at %v, having slept for %v", again.Sub(began), slept)
	}
	if again, slept := Since(at(t, 23*s, 123*s)); !again.Equal(woke) || slept != 100*s {
		t.Errorf("asked again: woke at %v, having slept for %v", again.Sub(began), slept)
	}
}

// Of a connection of which nothing is known it says nothing, however long the machine slept.
func TestThroughOfNone(t *testing.T) {
	Pretend(100 * s)
	if got := Through(time.Time{}, time.Time{}, time.Now()); got != 0 {
		t.Errorf("slept for %v", got)
	}
	if got := Through(began, time.Time{}, time.Now()); got != 100*s {
		t.Errorf("on one that never said a word: slept for %v", got)
	}
}

func TestPretend(t *testing.T) {
	before := time.Now()
	Pretend(100 * s)
	if got := Through(before, before, time.Now()); got != 100*s {
		t.Errorf("slept for %v", got)
	}
	Pretend(0)
	if got := Through(before, before, time.Now()); got != 0 {
		t.Errorf("never: slept for %v", got)
	}
}
