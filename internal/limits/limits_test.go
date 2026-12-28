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

// Where connections are stopped one after another, alike, than which one was let go far
// farther, the network does otherwise now, and it is learned of the third: whether that one
// goes on still or not. Not where another was let go farther meanwhile, nor where they are not
// alike, and one of them says that another was stopped by chance; and where the network went by
// nothing before that takes six.
func TestANetworkThatDoesOtherwise(t *testing.T) {
	far := carried(5000, 4000, time.Minute)
	few := func(packets int) Carried { return carried(packets, uint64(packets), 40*time.Millisecond) }
	for _, tc := range []struct {
		name  string
		lives bool
		loose time.Duration // how long ago the network was found to go by nothing; 0: never
		does  []Carried     // each connection's, one after another
		goes  int           // which of them ends unstopped
		learn int           // of which it is learned that they are stopped, after so many; 0: of none
		least int
	}{
		{"three alike", false, 0, []Carried{few(50), few(44), few(60)}, -1, 3, 44},
		{"three alike, the one before goes on", true, 0, []Carried{few(50), few(44), few(60)}, -1, 3, 44},
		{"three of few packets, one of three times as many", true, 0, []Carried{few(27), carried(80, 60, 2*time.Second), few(35)}, -1, 3, 27},
		{"one meanwhile went farther", true, 0, []Carried{few(50), few(44), carried(900, 700, 9*time.Second), few(60), few(50)}, 2, 0, 0},
		{"and three since", true, 0, []Carried{few(50), carried(900, 700, 9*time.Second), few(60), few(52), few(50)}, 1, 5, 50},
		{"one meanwhile went no farther", true, 0, []Carried{few(50), few(80), few(44), few(60)}, 1, 4, 44},
		{"not alike", true, 0, []Carried{few(50), carried(900, 700, 9*time.Second), few(60), carried(900, 700, 9*time.Second), few(50)}, -1, 0, 0},
		{"after much", true, 0, []Carried{carried(900, 700, 9*time.Second), carried(1100, 800, 8*time.Second), carried(1000, 750, 9*time.Second)}, -1, 3, 900},
		{"where it went by nothing", true, time.Hour, []Carried{few(50), few(44), few(60), few(50), few(44)}, -1, 0, 0},
		{"where it went by nothing, six", true, time.Hour, []Carried{few(50), few(44), few(60), few(50), few(44), few(48)}, -1, 6, 44},
	} {
		synctest.Test(t, func(t *testing.T) {
			l := New(Learned{}, nil, nil)
			c := l.Carries(time.Now(), func() Carried { return far })
			if time.Sleep(time.Minute); !tc.lives {
				c.End(far)
			}
			if tc.loose > 0 {
				l.loose = time.Now().Add(-tc.loose)
			}
			for i, did := range tc.does {
				time.Sleep(time.Second)
				mine := l.Carries(time.Now(), func() Carried { return did })
				time.Sleep(did.Lived)
				if i == tc.goes {
					mine.End(did)
					continue
				}
				if got, want := l.Stopped(mine.made, 0, did), i+1 == tc.learn; got != want {
					t.Errorf("%s: number %d: learned %v", tc.name, i+1, got)
				}
				mine.End(did)
			}
			least := 0
			for _, s := range l.Learned().Stops {
				if n := s.packets(); least == 0 || n < least {
					least = n
				}
			}
			if least != tc.least {
				t.Errorf("%s: one is known to be stopped after %d packets, not %d", tc.name, least, tc.least)
			}
			if tc.learn == 0 {
				return
			}
			// What went before says nothing any more: of the next like it, it is learned at once.
			time.Sleep(time.Second)
			if !l.Stopped(time.Now(), 0, tc.does[tc.learn-1]) {
				t.Errorf("%s: of the next it is not learned", tc.name)
			}
		})
	}
}

// One that went farther and was stopped after few packets itself does not say that the next was
// stopped by chance; one stopped after many does.
func TestOneStoppedAfterFewIsNoEvidence(t *testing.T) {
	for _, tc := range []struct {
		first Carried
		want  bool
	}{{carried(120, 90, 2*time.Second), true}, {carried(500, 400, 5*time.Second), false}} {
		synctest.Test(t, func(t *testing.T) {
			l := New(Learned{}, nil, nil)
			c := l.Carries(time.Now(), func() Carried { return tc.first })
			time.Sleep(tc.first.Lived)
			if !l.Stopped(c.made, 0, tc.first) {
				t.Fatal("of the first it is not learned")
			}
			c.End(tc.first)
			time.Sleep(time.Second)
			if got := l.Stopped(time.Now(), 0, carried(40, 30, 100*time.Millisecond)); got != tc.want {
				t.Errorf("after one of %d packets: learned %v", tc.first.Packets, got)
			}
		})
	}
}

// A network that was found to go by nothing, in an earlier run, and stops each after few packets
// now: that is seen of the sixth. One among them that is let go far says that it is by chance.
func TestANetworkThatWentByNothingDoesOtherwise(t *testing.T) {
	for _, tc := range []struct {
		one  int // which goes far, and ends unstopped
		want []bool
	}{
		{-1, []bool{false, false, false, false, false, true, true}},
		{3, []bool{false, false, false, false, false, false, false, false, false, true, true}},
	} {
		synctest.Test(t, func(t *testing.T) {
			l := New(Learned{Stops: []Stop{{time.Now(), carried(900, 700, 9*time.Second)}}, Known: 1, Loose: time.Now()}, nil, nil)
			for i, want := range tc.want {
				time.Sleep(time.Minute)
				did := carried(50+i, uint64(40+i), 50*time.Millisecond)
				if i == tc.one {
					did = carried(5000, 4000, 20*time.Second)
				}
				c := l.Carries(time.Now(), func() Carried { return did })
				time.Sleep(did.Lived)
				if i != tc.one && l.Stopped(c.made, 0, did) != want {
					t.Errorf("number %d: learned %v", i+1, !want)
				}
				c.End(did)
			}
			if few := l.Few(); few != 50 && tc.one < 0 || few != 54 && tc.one >= 0 {
				t.Errorf("one is stopped after %d packets, it is said", few)
			}
		})
	}
}

// Where the ways of a network were stopped one after another as one connected, that the
// connections of one went farther before says nothing: it is learned at once, though it was
// told of before, and though the network went by nothing.
func TestWaysStoppedOneAfterAnother(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil)
		far, few := carried(5000, 4000, time.Minute), carried(50, 40, 10*time.Millisecond)
		l.Carries(time.Now(), func() Carried { return far }).End(far)
		l.loose = time.Now()
		time.Sleep(time.Minute)
		at := time.Now()
		if l.Stopped(at, 0, few) {
			t.Error("it is learned of one that others were let go farther than")
		}
		if !l.Otherwise(at) || l.Few() != 50 {
			t.Errorf("one is stopped after %d packets, it is said", l.Few())
		}
		if l.Otherwise(at) {
			t.Error("it is learned of the same once more")
		}
		// Of one that was not told of it is learned as it is.
		l = New(Learned{}, nil, nil)
		l.Carries(time.Now(), func() Carried { return far }).End(far)
		l.loose = time.Now()
		time.Sleep(time.Minute)
		if at = time.Now(); l.Otherwise(at) || !l.Stopped(at, 0, few) || l.Few() != 50 {
			t.Errorf("one is stopped after %d packets, it is said", l.Few())
		}
	})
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

// What making the next connection takes is as the last few did, those left out that had
// nothing of an earlier one's to go on with; before any is known, as it is thought; and where
// all are such after all, as they did.
func TestWhatMakingAConnectionTakes(t *testing.T) {
	l := New(Learned{}, nil, nil)
	is := func(what string, mid, least, known int) {
		t.Helper()
		if m, f, n := l.Setup(); m != mid || f != least || n != known {
			t.Errorf("%s: %d, %d at the least, by %d", what, m, f, n)
		}
	}
	is("nothing is known", 0, 0, 0)
	l.Made(22, 12)
	is("thought", 12, 12, 0)
	for _, n := range []int{11, 14, 10} {
		l.Made(n, n)
	}
	is("made", 11, 10, 3)
	l.Made(21, 11)
	is("one that had nothing to go on with", 11, 10, 3)
	if kept := New(l.Learned(), nil, nil); kept.setup != 0 {
		t.Error("kept, though nothing was learned of when the network stops one")
	}
	l.Made(22, 12)
	l.Made(23, 13)
	is("three in a row had not", 23, 23, 1)
	l.Made(24, 14)
	is("nor another", 24, 23, 2)
	l.Made(10, 10)
	is("and one had again", 10, 10, 1)
	for n := range 2 * setupsKept {
		l.Made(10+n, 10+n)
	}
	is("the last of many", 10+2*setupsKept-setupsKept/2, 10+setupsKept, setupsKept)
	l.Stopped(time.Now().Add(-time.Second), 0, few(40))
	if kept := New(l.Learned(), nil, nil); kept.setup != 10+2*setupsKept-setupsKept/2 {
		t.Errorf("%d is kept", kept.setup)
	}
	(*Limits)(nil).Made(1, 1)
}
