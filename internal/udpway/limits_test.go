// SPDX-License-Identifier: AGPL-3.0-or-later

package udpway

import (
	"encoding/json"
	"testing"
	"time"
)

// passing is a port that began as a call does and let so many packets
// through until at.
func passing(l *Limits, packets int, at time.Time) *flow { return portOf(l, true, packets, at) }

func portOf(l *Limits, call bool, packets int, at time.Time) *flow {
	f := &flow{call: call}
	f.began.Store(at.Add(-time.Second).UnixNano())
	f.heard.Store(at.UnixNano())
	f.down.Store(int64(packets))
	l.began(f, at)
	return f
}

func TestLimitsLearn(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		packets int
		lived   time.Duration
		learned bool
		after   int
		within  time.Duration
	}{
		{"a third of what went through", 45, 300 * time.Millisecond, true, 15, 0},
		{"no fewer than five", 9, 0, true, 5, 0},
		{"no more than 64", 390, 0, true, 64, 0},
		{"fewer than eight: packets were lost", 7, time.Second, false, 0, 0},
		{"400 or more: nothing is counted", 400, 500 * time.Millisecond, true, 0, 0},
		{"stopped after some seconds: half as long", 5000, 8 * time.Second, true, 0, 4 * time.Second},
		{"no less than a second", 5000, 1600 * time.Millisecond, true, 0, time.Second},
		{"no longer than ports are used anyway", 5000, 70 * time.Second, true, 0, 0},
		{"both", 60, 4 * time.Second, true, 20, 2 * time.Second},
	} {
		l := NewLimits(Learned{}, nil, nil)
		f := passing(l, tc.packets, now)
		if got := l.stopped(f, tc.packets, tc.lived, now); got != tc.learned {
			t.Errorf("%s: learned %v", tc.name, got)
		}
		if after, within := l.now(); after != tc.after || within != tc.within {
			t.Errorf("%s: left after %d packets and %v, want %d and %v", tc.name, after, within, tc.after, tc.within)
		}
	}

	// Another port let three times as much through within the last minute:
	// packets were lost. Not one of longer ago, nor the port itself.
	l := NewLimits(Learned{}, nil, nil)
	f := passing(l, 45, now)
	passing(l, 135, now.Add(-30*time.Second))
	if l.stopped(f, 45, 0, now) || l.after.Load() != 0 {
		t.Error("learned of a port where another let three times as much through")
	}
	if !l.stopped(f, 45, 0, now.Add(31*time.Second)) || l.after.Load() != 15 {
		t.Error("a port of a minute ago counts still")
	}

	// The fewest of the last hour stands.
	l.stopped(passing(l, 90, now), 90, 0, now.Add(10*time.Minute))
	if n := l.after.Load(); n != 15 {
		t.Errorf("after one of 45 and one of 90, ports are left after %d", n)
	}
	l.stopped(passing(l, 90, now.Add(2*time.Hour)), 90, 0, now.Add(2*time.Hour))
	if n := l.after.Load(); n != 30 {
		t.Errorf("two hours after the one of 45, one of 90: ports are left after %d", n)
	}
	var none *Limits
	if none.left(now, true); !none.stopped(f, 45, 0, now) || none.stopped(f, 5, 0, now) {
		t.Error("where nothing is learned a stopped port is told of all the same")
	}

	// What a report has of it: the least of each.
	l = NewLimits(Learned{Stops: []Stop{{At: now.Add(-learnedFor), Packets: 9, Lived: time.Second}, {At: now, Packets: 90, Lived: 4 * time.Second}, {At: now, Packets: 200, Lived: 3 * time.Second}}}, nil, nil)
	if n, lived := l.Least(); n != 90 || lived != 3*time.Second {
		t.Errorf("the least is told as %d packets and %v", n, lived)
	}
	if n, lived := none.Least(); n != 0 || lived != 0 {
		t.Errorf("of nothing learned: %d packets and %v", n, lived)
	}
}

// Once a port was stopped each begins as a call does, and nothing is counted;
// it is once one of those is stopped too, and where that was as soon none
// begins so any more, unless it may have been chance.
func TestLimitsTryCallsFirst(t *testing.T) {
	now := time.Now()
	type step func(l *Limits)
	stop := func(call bool, packets int) step {
		return func(l *Limits) { l.stopped(portOf(l, call, packets, now), packets, 0, now) }
	}
	plain, call := func(n int) step { return stop(false, n) }, func(n int) step { return stop(true, n) }
	helped := func(l *Limits) { l.helped() }
	unanswered := func(l *Limits) { l.unanswered(now) }
	leave := func(n int) step {
		return func(l *Limits) {
			for range n {
				l.left(now, false)
			}
		}
	}
	for _, tc := range []struct {
		name  string
		steps []step
		calls calls
		after int
	}{
		{"one that did not begin so", []step{plain(45)}, callsGo, 0},
		{"another, begun before that was known", []step{plain(45), plain(40)}, callsGo, 0},
		{"one that did, as soon", []step{plain(45), call(50)}, callsUseless, 15},
		{"one that did, much sooner", []step{plain(45), call(21)}, callsGo, 7},
		{"two that did, much sooner", []step{plain(45), call(21), call(20)}, callsUseless, 6},
		{"one that did, as soon, where it had helped", []step{plain(45), helped, call(50)}, callsGo, 16},
		{"two that did", []step{plain(45), helped, call(50), call(40)}, callsUseless, 13},
		{"two that did, one having let twice as much through between them", []step{plain(45), helped, call(50), helped, call(40)}, callsGo, 13},
		{"two that did, nothing having been counted any more between them", []step{plain(45), helped, call(50), leave(5 * calmMovesOnce), call(40)}, callsGo, 13},
		{"those that did let much more through", []step{plain(20), call(100), call(95), call(150)}, callsGo, 31},
		{"one that began so of itself", []step{call(50)}, callsUnknown, 16},
		{"the same, and then one that did not", []step{call(50), plain(45)}, callsUseless, 15},
		{"the same, which had let more through", []step{call(120), plain(45)}, callsGo, 40},
		{"the same, and one more as soon", []step{call(120), plain(45), call(52)}, callsUseless, 15},
		{"those that did are not answered", []step{plain(45), unanswered}, callsUseless, 15},
		{"not answered, before one was stopped", []step{unanswered, plain(45)}, callsUseless, 15},
	} {
		l := NewLimits(Learned{}, nil, nil)
		for _, s := range tc.steps {
			s(l)
		}
		if after, _ := l.now(); l.calling() != tc.calls || after != tc.after {
			t.Errorf("%s: %d, left after %d packets; want %d, %d", tc.name, l.calling(), after, tc.calls, tc.after)
		}
		want := map[calls][3]string{callsUnknown: {"", FirstSTUN, FirstDNS}, callsGo: {FirstSTUN, FirstSTUN, FirstSTUN}, callsUseless: {"", "", FirstDNS}}[tc.calls]
		if got := [3]string{l.first(""), l.first(FirstSTUN), l.first(FirstDNS)}; got != want {
			t.Errorf("%s: %q goes first, want %q", tc.name, got, want)
		}
	}

	// A port that began as a call says nothing of one that did not.
	l := NewLimits(Learned{}, nil, nil)
	passing(l, 5000, now)
	if plain(45)(l); l.calling() != callsGo || l.helps() != 90 {
		t.Errorf("beside a port that let much through, having begun as a call: %+v", l.Learned())
	}
	// A day after they were no help they are tried once more.
	l = NewLimits(Learned{}, nil, nil)
	for _, s := range []step{plain(45), call(50)} {
		s(l)
	}
	if l.known != 2 {
		t.Errorf("two ports stopped as soon, and %d told of it", l.known)
	}
	for _, at := range []time.Time{now.Add(learnedFor - time.Minute), now.Add(learnedFor)} {
		l.stopped(portOf(l, false, 60, at), 60, 0, at)
		after, _ := l.now()
		if late := !at.Before(now.Add(learnedFor)); late && (l.calling() != callsGo || after != 0 || l.helps() != 120) || !late && (l.calling() != callsUseless || after != 20) {
			t.Errorf("%v later: %+v", at.Sub(now), l.Learned())
		}
	}
	var none *Limits
	if none.first("") != "" || none.first(FirstSTUN) != FirstSTUN || none.helps() != 0 {
		t.Error("where nothing is learned a way's own does not go first")
	}
}

func TestLimitsOfManyPackets(t *testing.T) {
	// A port stopped only after many packets was not stopped for how it began. Where that
	// tells, the next are left by time at once; else they begin as calls do first.
	now := time.Now()
	for _, tc := range []struct {
		name    string
		many    bool
		packets int
		lived   time.Duration
		calls   calls
		within  time.Duration
	}{
		{"many, and it tells", true, 1100, 7 * time.Second, callsUnknown, 3500 * time.Millisecond},
		{"many, and it does not", false, 1100, 7 * time.Second, callsGo, 0},
		{"few", true, 390, 7 * time.Second, callsGo, 0},
		{"many, but so soon that time says nothing", true, 1100, 900 * time.Millisecond, callsGo, 0},
	} {
		l := NewLimits(Learned{}, nil, nil)
		if tc.many {
			l.ManyTell()
		}
		if !l.stopped(portOf(l, false, tc.packets, now), tc.packets, tc.lived, now) {
			t.Errorf("%s: nothing was learned", tc.name)
		}
		if after, within := l.now(); l.calling() != tc.calls || after != 0 || within != tc.within {
			t.Errorf("%s: calls %d, left after %d packets and %v; want %d, 0 and %v", tc.name, l.calling(), after, within, tc.calls, tc.within)
		}
	}
	// One that is stopped after few packets later has the next begin as calls do still, and
	// what time told stands.
	l := NewLimits(Learned{}, nil, nil).ManyTell()
	l.stopped(portOf(l, false, 1100, now), 1100, 7*time.Second, now)
	l.stopped(portOf(l, false, 20, now.Add(2*time.Minute)), 20, 300*time.Millisecond, now.Add(2*time.Minute))
	if _, within := l.now(); l.calling() != callsGo || within != 3500*time.Millisecond {
		t.Errorf("then one of 20 packets: calls %d, left after %v", l.calling(), within)
	}
}

func TestLimitsLoosen(t *testing.T) {
	now := time.Now()
	left := func(l *Limits, n int, at time.Time) (after int) {
		for range n {
			l.left(at, false)
		}
		after, _ = l.now()
		return after
	}
	stops := func(n int) *Limits {
		l := NewLimits(Learned{}, nil, nil)
		for range n {
			l.stopped(passing(l, 45, now), 45, 0, now)
		}
		return l
	}
	// One alone may have been chance: twice as much after every eight.
	l := stops(1)
	for i, want := range []int{15, 30, 60, 120, 240, 0} {
		if got := left(l, min(i, 1)*calmMovesOnce, now); got != want {
			t.Errorf("a single port stopped, %d ports later: %d, want %d", i*calmMovesOnce, got, want)
		}
	}
	if l.stopped(passing(l, 45, now), 45, 0, now); left(l, calmMovesOnce, now) != 30 {
		t.Error("the next after nothing was counted any more is not the first again")
	}
	// Twice: after 64, and for an hour not more than half of what went through.
	l = stops(2)
	if a, b, c := left(l, calmMoves-1, now), left(l, 1, now), left(l, calmMoves, now.Add(50*time.Minute)); a != 15 || b != 22 || c != 22 {
		t.Errorf("after 63, 64 and 128 ports: %d, %d, %d", a, b, c)
	}
	if n := left(l, calmMoves, now.Add(61*time.Minute)); n != 44 {
		t.Errorf("an hour after the last: %d", n)
	}
	// Leaving them that fast is what one does that sends fast: first half of what went
	// through. If it is as many still, the network counts nothing.
	l = stops(2)
	for _, want := range []int{22, 44, 88, 176, 0, 0} {
		l.left(now, true)
		if n, _ := l.now(); n != want {
			t.Errorf("left that fast: %d, want %d", n, want)
		}
	}
	// By time as by packets.
	l = NewLimits(Learned{}, nil, nil)
	for range 2 {
		l.stopped(passing(l, 1000, now), 1000, 8*time.Second, now)
	}
	left(l, calmMoves, now)
	if _, w := l.now(); w != 4*time.Second {
		t.Errorf("within the hour ports are used for %v, stopped after 8 s", w)
	}
	for _, want := range []time.Duration{16 * time.Second, 0} {
		left(l, calmMoves, now.Add(2*time.Hour))
		if _, w := l.now(); w != want {
			t.Errorf("for %v, want %v", w, want)
		}
	}
	// One alone: not after eight, some seconds each, and then well beyond what stopped it.
	l = NewLimits(Learned{}, nil, nil)
	l.stopped(passing(l, 1000, now), 1000, 6*time.Second, now)
	for _, step := range []struct {
		ports int
		want  time.Duration
	}{{calmMovesOnce, 3 * time.Second}, {calmMoves - calmMovesOnce, 12 * time.Second}, {calmMoves, 0}} {
		left(l, step.ports, now)
		if _, w := l.now(); w != step.want {
			t.Errorf("one was stopped after 6 s, and %d ports more were left: they are used for %v, want %v", step.ports, w, step.want)
		}
	}
}

func TestLimitsAreKept(t *testing.T) {
	kept := make(chan struct{}, 8)
	l := NewLimits(Learned{}, nil, func() { kept <- struct{}{} })
	now := time.Now()
	l.stopped(passing(l, 60, now), 60, 3*time.Second, now)
	select {
	case <-kept:
	case <-time.After(2 * time.Second):
		t.Fatal("not kept")
	}
	raw, err := json.Marshal(l.Learned())
	if err != nil {
		t.Fatal(err)
	}
	var back Learned
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	again := NewLimits(back, nil, nil)
	if after, within := again.now(); after != 20 || within != 1500*time.Millisecond || again.known != 1 {
		t.Errorf("learned %s, and after a restart %d, %v, %d", raw, after, within, again.known)
	}
	back.Stops[0].At = now.Add(-learnedFor)
	if after, within := NewLimits(back, nil, nil).now(); after != 0 || within != 0 || !back.Stale(now) {
		t.Errorf("a day later: %d, %v", after, within)
	}
	if !(Learned{}).Stale(now) {
		t.Error("nothing learned, and kept")
	}

	// What is known of ports that begin as calls do is kept as well, a day long
	// from when it was learned.
	l = NewLimits(Learned{}, nil, nil)
	l.stopped(portOf(l, false, 45, now), 45, 0, now)
	raw, _ = json.Marshal(l.Learned())
	back = Learned{}
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if again := NewLimits(back, nil, nil); again.calling() != callsGo || again.helps() != 90 || again.proved || back.Stale(now.Add(learnedFor-time.Minute)) || !back.Stale(now.Add(learnedFor)) {
		t.Errorf("kept as %s, and read as %+v", raw, again.Learned())
	}
	l.helped()
	if raw, _ = json.Marshal(l.Learned()); json.Unmarshal(raw, &back) != nil || !NewLimits(back, nil, nil).proved {
		t.Errorf("that they help is kept as %s", raw)
	}
	// What v0.82.0 left, which counted at once: they are tried.
	var old Learned
	if err := json.Unmarshal([]byte(`{"after":13,"within":2000000000,"known":3,"stops":[{"at":"`+now.Add(-2*time.Hour).Format(time.RFC3339)+`","packets":40,"lived":500000000},{"at":"`+
		now.Add(-time.Minute).Format(time.RFC3339)+`","packets":50,"lived":4000000000}]}`), &old); err != nil {
		t.Fatal(err)
	}
	again = NewLimits(old, nil, nil)
	if after, within := again.now(); again.calling() != callsGo || again.helps() != 100 || after != 0 || within != 0 || again.known != 0 {
		t.Errorf("of v0.82.0's: %+v", again.Learned())
	}
	if old.Calls, old.Plain = 7, 0; NewLimits(old, nil, nil).calling() != callsUnknown {
		t.Error("what no release says is taken for something")
	}
}
