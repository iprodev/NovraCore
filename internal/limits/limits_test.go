// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

func carried(packets int, kb uint64, lived time.Duration) Carried {
	return Carried{Packets: packets, Bytes: kb << 10, Lived: lived}
}

func renews(l *Limits) (after time.Duration, kb uint64) {
	after, bytes, _ := l.Renew()
	return after, bytes >> 10
}

// A connection is made anew at half of the least that those stopped carried, by time
// and by bytes, once one was; and not for one stopped after so few packets that this
// is no help. Each is told of once.
func TestAConnectionIsMadeAnewInTime(t *testing.T) {
	l := New(Learned{}, nil, nil)
	made := time.Now()
	next := func() time.Time { made = made.Add(time.Second); return made }
	if after, kb := renews(l); after != 0 || kb != 0 {
		t.Errorf("with nothing learned: after %v, %d KB", after, kb)
	}
	if !l.Stopped(next(), carried(130, 90, 2*time.Second)) {
		t.Error("nothing is learned of one stopped after few packets")
	}
	if after, kb := renews(l); after != 0 || kb != 0 {
		t.Errorf("of one stopped after few packets: after %v, %d KB", after, kb)
	}
	_, _, changed := l.Renew()
	l.Stopped(next(), carried(900, 600, 8*time.Second))
	select {
	case <-changed:
	default:
		t.Error("nobody is told")
	}
	if after, kb := renews(l); after != 4*time.Second || kb != 300 {
		t.Errorf("after %v, %d KB", after, kb)
	}
	if l.Stopped(made, carried(500, 100, time.Second)) {
		t.Error("the same connection is learned of twice")
	}
	l.Stopped(next(), carried(1200, 1000, 6*time.Second))
	l.Stopped(next(), carried(800, 500, 9*time.Second))
	if after, kb := renews(l); after != 3*time.Second || kb != 250 {
		t.Errorf("after two more: after %v, %d KB", after, kb)
	}
	if told := l.Tell(); told.Least != carried(130, 90, 2*time.Second) || told.Again != 3 || told.Anew != 0 {
		t.Errorf("told %+v", told)
	}
	l.Anew()
	if told := l.Tell(); told.Anew != 1 || told.Again != 0 || told.Least.Packets != 130 {
		t.Errorf("told again %+v", told)
	}
	// Where the system tells of no packets they are taken to be as many as its bytes are for.
	l = New(Learned{}, nil, nil)
	l.Stopped(next(), Carried{Bytes: 600 << 10, Lived: 8 * time.Second})
	if after, _ := renews(l); after != 4*time.Second {
		t.Errorf("with no packets known: after %v", after)
	}
	var none *Limits
	if none.Stopped(made, Carried{}) || none.Carries(made, nil) != nil || none.Tell() != (Told{}) {
		t.Error("a nil Limits learns")
	}
	none.Anew()
	none.Carries(made, nil).End(Carried{})
}

// One is stopped by chance, and nothing learned of it, where another carried more than
// twice as much within the hour, whichever of the three the network may go by: while it
// goes on, and once it is over. One that carried as much by one of them says nothing:
// the network may go by that.
func TestOneStoppedByChance(t *testing.T) {
	stop := carried(500, 400, 7*time.Second)
	for _, tc := range []struct {
		name  string
		other Carried
		want  bool
	}{
		{"none other", Carried{}, true},
		{"more than twice as much by all", carried(1001, 900, 15*time.Second), false},
		{"no longer", carried(5000, 4000, 8*time.Second), true},
		{"no more packets", carried(900, 4000, time.Minute), true},
		{"no more bytes", carried(5000, 700, time.Minute), true},
	} {
		for _, live := range []bool{true, false} {
			synctest.Test(t, func(t *testing.T) {
				l := New(Learned{}, nil, nil)
				c := l.Carries(time.Now(), func() Carried { return tc.other })
				time.Sleep(time.Minute)
				if !live {
					c.End(tc.other)
				}
				mine := l.Carries(time.Now(), func() Carried { return stop })
				if got := l.Stopped(mine.made, stop); got != tc.want {
					t.Errorf("%s, which goes on %v: learned %v", tc.name, live, got)
				}
				if !live && !tc.want {
					time.Sleep(passedFor)
					if !l.Stopped(time.Now(), stop) {
						t.Errorf("%s, an hour ago: nothing is learned", tc.name)
					}
				}
			})
		}
	}
}

// Connections made anew with none stopped have the next go on for longer, far beyond
// what one carried that was stopped: soon where that was one alone, and else later, and
// not within the hour; until there is nothing to be made anew for.
func TestLimitsLoosen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil)
		anew := func(n int) {
			for range n {
				l.Anew()
			}
		}
		l.Stopped(time.Now(), carried(900, 600, 8*time.Second))
		anew(calmOnce - 1)
		if after, _ := renews(l); after != 4*time.Second {
			t.Errorf("too soon: after %v", after)
		}
		anew(1)
		if after, kb := renews(l); after != 16*time.Second || kb != 1200 {
			t.Errorf("after one stopped, by chance or not: after %v, %d KB", after, kb)
		}
		time.Sleep(time.Second)
		l.Stopped(time.Now(), carried(900, 600, 7*time.Second))
		if after, kb := renews(l); after != 3500*time.Millisecond || kb != 300 {
			t.Errorf("a second one: after %v, %d KB", after, kb)
		}
		anew(5 * calm)
		if after, _ := renews(l); after != 3500*time.Millisecond {
			t.Errorf("within the hour it goes on for longer than half of that: %v", after)
		}
		time.Sleep(heldFor)
		anew(calm)
		if after, kb := renews(l); after != 14*time.Second || kb != 1200 {
			t.Errorf("an hour on: after %v, %d KB", after, kb)
		}
		anew(4 * calm)
		if after, kb := renews(l); after != 0 || kb != 0 || !l.Learned().Stale(time.Now()) {
			t.Errorf("in the end: after %v, %d KB", after, kb)
		}
		l.Stopped(time.Now(), carried(900, 600, 8*time.Second))
		if after, _ := renews(l); after != 4*time.Second {
			t.Errorf("and one stopped after that: after %v", after)
		}
	})
}

// What was learned is kept, and stands for a day.
func TestLimitsAreKept(t *testing.T) {
	kept := make(chan struct{}, 8)
	l := New(Learned{}, nil, func() { kept <- struct{}{} })
	l.Stopped(time.Now(), carried(900, 600, 8*time.Second))
	<-kept
	raw, _ := json.Marshal(l.Learned())
	var back Learned
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if after, kb := renews(New(back, nil, nil)); after != 4*time.Second || kb != 300 {
		t.Errorf("after a restart: after %v, %d KB, of %s", after, kb, raw)
	}
	now := time.Now()
	if back.Stale(now.Add(learnedFor-time.Minute)) || !back.Stale(now.Add(learnedFor+time.Minute)) {
		t.Error("it does not stand for a day")
	}
	back.Stops[0].At = now.Add(-learnedFor)
	if after, _ := renews(New(back, nil, nil)); after != 0 {
		t.Errorf("a day later: after %v", after)
	}
}
