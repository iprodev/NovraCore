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
	if !l.Stopped(next(), 0, carried(130, 90, 2*time.Second)) {
		t.Error("nothing is learned of one stopped after few packets")
	}
	if after, kb := renews(l); after != 0 || kb != 0 {
		t.Errorf("of one stopped after few packets: after %v, %d KB", after, kb)
	}
	_, _, changed := l.Renew()
	l.Stopped(next(), 0, carried(900, 600, 8*time.Second))
	select {
	case <-changed:
	default:
		t.Error("nobody is told")
	}
	if after, kb := renews(l); after != 4*time.Second || kb != 300 {
		t.Errorf("after %v, %d KB", after, kb)
	}
	if l.Stopped(made, 0, carried(500, 100, time.Second)) {
		t.Error("the same connection is learned of twice")
	}
	l.Stopped(next(), 0, carried(1200, 1000, 6*time.Second))
	l.Stopped(next(), 0, carried(800, 500, 9*time.Second))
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
	l.Stopped(next(), 0, Carried{Bytes: 600 << 10, Lived: 8 * time.Second})
	if after, _ := renews(l); after != 4*time.Second {
		t.Errorf("with no packets known: after %v", after)
	}
	var none *Limits
	if none.Stopped(made, 0, Carried{}) || none.Carries(made, nil) != nil || none.Tell() != (Told{}) {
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
				if got := l.Stopped(mine.made, 0, stop); got != tc.want {
					t.Errorf("%s, which goes on %v: learned %v", tc.name, live, got)
				}
				if !live && !tc.want {
					time.Sleep(passedFor)
					if !l.Stopped(time.Now(), 0, stop) {
						t.Errorf("%s, an hour ago: nothing is learned", tc.name)
					}
				}
			})
		}
	}
}

// Of one on which nothing went for a while when it was found stopped nothing is learned.
func TestAnIdleOneTellsNothing(t *testing.T) {
	l := New(Learned{}, nil, nil)
	if l.Stopped(time.Now(), idleMost, carried(900, 600, 8*time.Second)) || !l.Learned().Stale(time.Now()) {
		t.Error("something is learned of one that was idle")
	}
	if !l.Stopped(time.Now(), idleMost-time.Millisecond, carried(900, 600, 8*time.Second)) {
		t.Error("nothing is learned of one that was not")
	}
}

// Where connections are stopped by chance while others are made anew in time, the network
// goes by no certain amount: they are made anew no more, and nothing is learned there for
// a day, in the next run neither. One such now and then is no matter.
func TestANetworkThatGoesByNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil)
		stop := func(packets int, kb uint64, lived time.Duration) bool {
			time.Sleep(time.Second)
			c := l.Carries(time.Now(), func() Carried { return carried(packets, kb, lived) })
			got := l.Stopped(c.made, 0, carried(packets, kb, lived))
			c.End(carried(packets, kb, lived))
			return got
		}
		if !stop(900, 600, time.Minute) {
			t.Fatal("nothing is learned of the first")
		}
		for range calmOnce - 2 {
			l.Anew()
		}
		if stop(300, 150, 9*time.Second) {
			t.Error("one that carried less than half as much is not by chance")
		}
		if after, _ := renews(l); after != 30*time.Second {
			t.Errorf("one by chance: after %v", after)
		}
		if stop(200, 100, 20*time.Second); !l.Learned().Loose.Equal(time.Now()) {
			t.Errorf("two by chance: %+v", l.Learned())
		}
		for range 2 {
			if after, kb := renews(l); after != 0 || kb != 0 {
				t.Errorf("made anew after %v and %d KB", after, kb)
			}
			if stop(5000, 9000, time.Hour) {
				t.Error("something is learned there")
			}
			l = New(l.Learned(), nil, nil)
		}
		time.Sleep(looseFor)
		if !stop(900, 600, time.Minute) {
			t.Error("nothing is learned a day later")
		}

		// One in more than sixty-four made anew.
		for range 4 {
			stop(300, 150, 9*time.Second)
			for range calm + 1 {
				l.Anew()
			}
			stop(900, 600, time.Minute)
		}
		if after, _ := renews(l); after != 30*time.Second || !l.Learned().Loose.Before(time.Now().Add(-looseFor)) {
			t.Errorf("one now and then: after %v, %+v", after, l.Learned())
		}
	})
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
		if l.Trying() {
			t.Error("with nothing learned it is tried whether they are stopped still")
		}
		l.Stopped(time.Now(), 0, carried(900, 600, 8*time.Second))
		anew(calmOnce - 1)
		if after, _ := renews(l); after != 4*time.Second || l.Trying() {
			t.Errorf("too soon: after %v, tried %v", after, l.Trying())
		}
		anew(1)
		if after, kb := renews(l); after != 16*time.Second || kb != 1200 || !l.Trying() {
			t.Errorf("after one stopped, by chance or not: after %v, %d KB, tried %v", after, kb, l.Trying())
		}
		time.Sleep(time.Second)
		l.Stopped(time.Now(), 0, carried(900, 600, 7*time.Second))
		if after, kb := renews(l); after != 3500*time.Millisecond || kb != 300 || l.Trying() {
			t.Errorf("a second one: after %v, %d KB, tried %v", after, kb, l.Trying())
		}
		anew(5 * calm)
		if after, _ := renews(l); after != 3500*time.Millisecond || l.Trying() {
			t.Errorf("within the hour it goes on for longer than half of that: %v", after)
		}
		time.Sleep(heldFor)
		anew(calm)
		if after, kb := renews(l); after != 14*time.Second || kb != 1200 || !l.Trying() {
			t.Errorf("an hour on: after %v, %d KB, tried %v", after, kb, l.Trying())
		}
		anew(4 * calm)
		if after, kb := renews(l); after != 0 || kb != 0 || l.Trying() || !l.Learned().Stale(time.Now()) {
			t.Errorf("in the end: after %v, %d KB", after, kb)
		}
		l.Stopped(time.Now(), 0, carried(900, 600, 8*time.Second))
		if after, _ := renews(l); after != 4*time.Second {
			t.Errorf("and one stopped after that: after %v", after)
		}
	})
}

// What was learned is kept, and stands for a day.
func TestLimitsAreKept(t *testing.T) {
	kept := make(chan struct{}, 8)
	l := New(Learned{}, nil, func() { kept <- struct{}{} })
	l.Stopped(time.Now(), 0, carried(900, 600, 8*time.Second))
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

// After how few packets short connections are stopped, by those there were lately: the next
// to fewest, but for those few that were stopped far sooner than the others went, as over a
// port of one that was. It only comes down, until it is found that none are stopped.
func TestShortConnectionsStoppedSooner(t *testing.T) {
	stops := func(packets int) *Limits {
		return New(Learned{Short: true, Known: 1, Stops: []Stop{{At: time.Now(), Carried: Carried{Packets: packets, Lived: time.Second}}}}, nil, nil)
	}
	few := func(l *Limits) int { n, _ := l.Short(); return n }
	for _, tc := range []struct {
		name string
		over []int // packets; below 0, stopped after so many
		want int
	}{
		{"none stopped", []int{30, 32, 31, 8, 33}, 53},
		{"one, by chance", []int{30, 32, 31, -14, 33, 35, 30}, 53},
		{"two by chance, among many", []int{30, 32, 31, -14, 33, 35, 30, 31, 29, 34, -9, 33, 32}, 53},
		{"later than was known", []int{30, -56, 31, -54, 33}, 53},
		{"a little sooner, now and then", []int{30, 32, -41, 33, 31, 35, 30, 32, -40, 33, 31, 30, -46}, 41},
		{"and two by chance beside", []int{30, 32, -41, 33, -9, 31, 35, 30, 32, -40, 33, 31, 30, -14}, 40},
		{"far sooner, each of them", []int{30, 32, 31, -21, -23, -22, -20}, 21},
		{"by time: what each carried until then", []int{97, 95, 10, 10, -11, 10, -10, 10, -11}, 11},
		{"by chance as they were done, each let go long before", []int{50, 49, 51, 48, -52, 50, 47, 49, 51, 50, 48, 46, 50, -51, 49, 50}, 53},
		{"as they were done, one in three", []int{50, -49, 51, 48, -52, 50, -47, 49, 51, -50, 48, 46, -50, 51, 49, 50}, 49},
	} {
		l := stops(53)
		for _, n := range tc.over {
			l.ShortOver(max(n, -n), n < 0)
		}
		if got := few(l); got != tc.want {
			t.Errorf("%s: after %d packets, not %d", tc.name, got, tc.want)
		}
		if got := l.ShortStopped(); got != (tc.want < 53) {
			t.Errorf("%s: short ones are stopped as well: %v", tc.name, got)
		}
		if got := few(New(l.Learned(), nil, nil)); got != tc.want {
			t.Errorf("%s: after %d packets, not %d, when it is known from before", tc.name, got, tc.want)
		}
		for range 2 * shortKept {
			l.ShortOver(36, false)
		}
		if got := few(l); got != tc.want {
			t.Errorf("%s: after %d packets, not %d, once many more were not stopped", tc.name, got, tc.want)
		}
		if l.Opened(300); few(l) != 0 {
			t.Errorf("%s: something is left of it once one carried on", tc.name)
		}
	}
}

// The first way over short connections has to show that they carry; what a run knew of that
// the next knows, until they are given up.
func TestWhetherShortConnectionsWereSeenToCarry(t *testing.T) {
	l := New(Learned{Known: 1, Stops: []Stop{{At: time.Now(), Carried: Carried{Packets: 53, Lived: time.Second}}}}, nil, nil)
	if l.ShortNew() {
		t.Error("new before the session goes over them")
	}
	if !l.GoShort() || !l.ShortNew() {
		t.Error("not new though none was seen to carry")
	}
	if l.ShortDid(); l.ShortNew() {
		t.Error("new though they were seen to carry")
	}
	if New(l.Learned(), nil, nil).ShortNew() {
		t.Error("new in the next run")
	}
	if l.NoShort(); l.ShortNew() || New(l.Learned(), nil, nil).ShortNew() {
		t.Error("new though there are to be none")
	}
	var none *Limits
	if none.ShortDid(); none.ShortNew() {
		t.Error("new where nothing is learned")
	}
}
