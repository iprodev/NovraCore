// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

// few is a connection stopped after so many packets.
func few(packets int) Carried {
	return Carried{Packets: packets, Bytes: uint64(packets) * packetTakes, Lived: time.Second}
}

func stop(l *Limits, c Carried) {
	time.Sleep(time.Second)
	l.Stopped(time.Now(), 0, c)
}

// One of which none was stopped yet goes by the most that others of its kind were let carry;
// once one of its own was, by that alone: less, or more.
func TestTheFirstGuessIsTheMostOfTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := NewKin(Learned{})
		of := func() *Limits { return New(Learned{}, nil, nil).Of(k, nil) }
		whole, decoy, split, last := of(), of(), of(), of()
		if whole.Few() != 0 || split.Few() != 0 {
			t.Fatal("something is known before any was stopped")
		}
		stop(whole, few(126))
		stop(whole, few(26)) // the name was seen by then
		stop(decoy, few(114))
		if got := split.Few(); got != 126 {
			t.Errorf("the first guess is %d packets, not the most any was let carry", got)
		}
		if split.FewOwn() != 0 || whole.FewOwn() != 26 || decoy.Few() != 114 {
			t.Errorf("by their own: %d, %d and %d", split.FewOwn(), whole.FewOwn(), decoy.Few())
		}
		stop(split, few(150))
		if got := split.Few(); got != 150 {
			t.Errorf("once one of its own was stopped it goes by %d", got)
		}
		stop(split, few(90))
		if got, others := split.Few(), last.Few(); got != 90 || others != 150 {
			t.Errorf("after another: %d, and those of which none was yet %d", got, others)
		}
		// What short ones of one way tell says nothing of the others.
		if !decoy.GoShort() {
			t.Fatal("decoy does not go over short ones")
		}
		for range 6 {
			decoy.ShortOver(40, true)
		}
		if decoy.Few() != 40 || split.Few() != 90 || last.Few() != 150 {
			t.Errorf("after decoy's short ones were stopped: %d, %d, %d", decoy.Few(), split.Few(), last.Few())
		}
		decoy.NoShort()
		if decoy.Few() != 0 || split.Few() != 90 || last.Few() != 150 || !last.MayGoShort() {
			t.Errorf("decoy's were of no use, and the others are left at %d and %d", split.Few(), last.Few())
		}
		time.Sleep(learnedFor)
		if last.Few() != 0 {
			t.Error("a day later the guess stands")
		}
	})
}

// So is when one is made anew in time; and one that was made anew by the guess, and was not
// stopped, goes by it as by its own from then on.
func TestTheGuessOfWhenOneIsMadeAnew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := NewKin(Learned{})
		a, b, c := New(Learned{}, nil, nil).Of(k, nil), New(Learned{}, nil, nil).Of(k, nil), New(Learned{}, nil, nil).Of(k, nil)
		a.Stopped(time.Now(), 0, carried(900, 600, 8*time.Second))
		b.Stopped(time.Now(), 0, carried(500, 330, 5*time.Second))
		if after, kb := renews(c); after != 4*time.Second || kb != 300 {
			t.Errorf("the guess is after %v, %d KB", after, kb)
		}
		for range calmOnce {
			c.Anew()
		}
		if after, _ := renews(c); after != 16*time.Second {
			t.Errorf("after some that were not stopped: %v", after)
		}
		if after, _ := renews(a); after != 4*time.Second {
			t.Errorf("and the other's: %v", after)
		}
	})
}

// What a release of before knew of all the ways of a kind together is the first guess of each:
// that the session went over short connections, too, but not that there were to be none.
func TestWhatWasKnownOfAllOfAKind(t *testing.T) {
	before := Learned{Known: 2, Short: true, Stops: []Stop{{At: time.Now(), Carried: few(132)}, {At: time.Now(), Carried: few(118)}}}
	k := NewKin(before)
	l := New(Learned{}, nil, nil).Of(k, nil)
	if n, on := l.Short(); !on || n != 132 || l.ShortNew() {
		t.Errorf("over short ones: %v, by %d packets, new: %v", on, n, l.ShortNew())
	}
	// But not one that knows better itself.
	own := New(Learned{Known: 1, Stops: []Stop{{At: time.Now(), Carried: few(60)}}}, nil, nil).Of(k, nil)
	if _, on := own.Short(); on || own.Few() != 60 {
		t.Errorf("one of which one was stopped: short %v, by %d", on, own.Few())
	}
	before.Short, before.NoShort = false, time.Now().Add(time.Hour)
	l = New(Learned{}, nil, nil).Of(NewKin(before), nil)
	if _, on := l.Short(); on || l.Few() != 132 || !l.MayGoShort() {
		t.Errorf("where there were to be none: short %v, by %d, may %v", on, l.Few(), l.MayGoShort())
	}
	before.Stops[0].At, before.Stops[1].At = time.Now().Add(-learnedFor), time.Now().Add(-learnedFor)
	before.Short = true
	l = New(Learned{}, nil, nil).Of(NewKin(before), nil)
	if _, on := l.Short(); on || l.Few() != 0 {
		t.Errorf("a day later: short %v, by %d", on, l.Few())
	}
}

// Short ones that were of no use are not tried again for a while, longer each time; once, the
// first time, sooner: where a whole one was let carry half as much again as they were judged
// by. And that is known in the next run.
func TestHowLongShortOnesAreLeft(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil).Of(NewKin(Learned{}), nil)
		stop(l, few(60))
		for i, want := range []time.Duration{2 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, time.Hour, time.Hour} {
			if !l.GoShort() {
				t.Fatalf("time %d: they may not be tried", i+1)
			}
			l.NoShort()
			if got := l.NoShortFor(); got != want || !l.Useless() {
				t.Errorf("time %d: left for %v, not %v; of no use %v", i+1, got, want, l.Useless())
			}
			time.Sleep(want - time.Second)
			if back := New(l.Learned(), nil, nil); l.Few() != 0 || !l.NoShorts() || !back.NoShorts() || back.NoShortFor() != want {
				t.Errorf("time %d: tried again too soon, or not known in the next run", i+1)
			}
			time.Sleep(time.Second)
			if l.NoShorts() || l.Useless() || l.NoShortFor() != 0 {
				t.Errorf("time %d: not tried again after %v", i+1, want)
			}
		}

		l = New(Learned{}, nil, nil).Of(NewKin(Learned{}), nil)
		stop(l, few(60))
		judged := func() {
			t.Helper()
			if !l.GoShort() {
				t.Fatal("they may not be tried")
			}
			for range 4 {
				l.ShortOver(40, true)
			}
			l.NoShort()
			// Those that were there yet are stopped too, all at once and sooner: that is
			// not held against them the next time.
			for range 3 {
				l.ShortOver(8, true)
			}
		}
		judged()
		stop(l, few(59))
		if !l.NoShorts() {
			t.Error("one that carried hardly more has them tried sooner")
		}
		stop(l, few(61))
		if l.NoShorts() || l.Few() != 61 {
			t.Errorf("one that carried half as much again as they were judged by does not: %d", l.Few())
		}
		judged()
		if stop(l, few(200)); !l.NoShorts() || l.NoShortFor() != 10*time.Minute {
			t.Errorf("they are tried sooner twice, or left for %v the second time", l.NoShortFor())
		}
		// Seen to carry, it begins anew.
		time.Sleep(10 * time.Minute)
		if !l.GoShort() {
			t.Fatal("they may not be tried again")
		}
		l.ShortDid()
		l.NoShort()
		if got := l.NoShortFor(); got != 2*time.Minute {
			t.Errorf("after they carried they are left for %v", got)
		}
	})
}

// Where those of three ways one after another were of no use, those of the next wait: a minute,
// then two, four, eight, ten at the most; one that is known to be of no use without a try does
// not count, nor hold up one that goes over them already; and one that carries ends it.
func TestTurnsOfShortOnes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k, turns := NewKin(Learned{}), NewTurns(nil)
		of := func() *Limits {
			l := New(Learned{}, nil, nil).Of(k, turns)
			stop(l, few(120))
			return l
		}
		on := of()
		on.GoShort()
		if l := of(); true {
			l.GoShort()
			l.NotWorth()
		}
		for i, wait := range []time.Duration{0, 0, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute} {
			l, next := of(), of()
			if !l.GoShort() {
				t.Fatalf("way %d has no turn", i+1)
			}
			l.NoShort()
			if wait > 0 {
				time.Sleep(wait - 2*time.Second)
				if next.MayGoShort() || next.GoShort() || next.Few() == 0 {
					t.Errorf("after %d of no use the next does not wait", i+1)
				}
				if _, still := on.Short(); !still || !on.GoShort() {
					t.Error("one that goes over them is held up")
				}
				time.Sleep(2 * time.Second)
			}
			if !next.MayGoShort() {
				t.Errorf("after %d of no use the next waits for more than %v", i+1, wait)
			}
		}
		l, next := of(), of()
		l.GoShort()
		l.ShortDid()
		for range 2 {
			l := of()
			l.GoShort()
			l.NoShort()
		}
		if !next.MayGoShort() {
			t.Error("one carried, and two that did not hold up the next")
		}
	})
}

// Of the connections stopped those are kept for the next run that say the most.
func TestWhatIsKeptOfTheStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil)
		for _, n := range []int{126, 60, 24, 80, 90, 85, 88, 70, 71, 72, 73} {
			stop(l, few(n))
		}
		raw, _ := json.Marshal(l.Learned())
		var back Learned
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		if len(back.Stops) > stopsLeft+3 {
			t.Errorf("%d are kept", len(back.Stops))
		}
		k := NewKin(Learned{})
		if own, other := New(back, nil, nil).Of(k, nil), New(Learned{}, nil, nil).Of(k, nil); own.Few() != 24 || other.Few() != 126 {
			t.Errorf("in the next run it goes by %d, and the others by %d", own.Few(), other.Few())
		}
	})
}

// A way that never goes over short connections does not where the last run had it do so,
// whether that knew it of the way itself or of all of its kind; that short ones of it were of
// no use, or stopped sooner, is forgotten too. How much one connection carries is learned of
// it as of any.
func TestAWayThatStaysWhole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		short := Learned{Short: true, Known: 1, Alone: true, Stops: []Stop{{At: now, Carried: few(130)}}, Fewer: 60, At: now}
		no := short
		no.Short, no.NoShort, no.Rests, no.Judged = false, now.Add(time.Hour), 3, 60
		ofAll := NewKin(Learned{Short: true, Known: 1, Stops: []Stop{{At: now, Carried: few(130)}}, At: now})
		for what, l := range map[string]*Limits{
			"it went over them":                New(short, nil, nil).Whole().Of(NewKin(Learned{}), nil),
			"they were of no use":              New(no, nil, nil).Whole().Of(NewKin(Learned{}), nil),
			"ways of its kind went over them":  New(Learned{}, nil, nil).Whole().Of(ofAll, nil),
			"and the way itself, in a release": New(short, nil, nil).Whole().Of(ofAll, nil),
		} {
			if _, on := l.Short(); on || l.ShortNew() || l.MayGoShort() || l.GoShort() || l.NoShorts() || l.Useless() || l.NoShortFor() > 0 {
				t.Errorf("%s: it goes over short connections, or did", what)
			}
			if l.Few() != 130 {
				t.Errorf("%s: a connection is stopped after %d packets, not 130", what, l.Few())
			}
			if kept := l.Learned(); kept.Short || !kept.NoShort.IsZero() || kept.Fewer > 0 {
				t.Errorf("%s: kept on: %+v", what, kept)
			}
			stop(l, Carried{Packets: 900, Bytes: 900 * packetTakes, Lived: 20 * time.Second})
			if after, bytes, _ := l.Renew(); after != 10*time.Second || bytes != 450*packetTakes {
				t.Errorf("%s: one that was stopped after 900 packets: the next is made anew after %v, %d bytes", what, after, bytes)
			}
		}
	})
}
