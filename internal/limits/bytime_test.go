// SPDX-License-Identifier: AGPL-3.0-or-later

package limits

import (
	"testing"
	"testing/synctest"
	"time"
)

func lived(d time.Duration) Carried { return Carried{Packets: 600, Bytes: 400 << 10, Lived: d} }

// By time: each takes the other's place within half of the shortest life seen, not sooner than
// can be; that one lived for much longer than another is no sign of chance.
func TestHalfOfTheShortestLife(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil).ByTime()
		after := func() time.Duration { d, _ := renews(l); return d }
		stop := func(d time.Duration) {
			made := time.Now()
			time.Sleep(d)
			c := l.Carries(made, func() Carried { return lived(d) })
			c.End(lived(d))
			l.Stopped(made, 0, lived(d))
		}
		if after() != 0 || !l.Timed() {
			t.Fatal("something is known before any was stopped")
		}
		stop(6 * time.Second)
		if after() != 3*time.Second {
			t.Errorf("after one of 6 s: %v", after())
		}
		stop(2400 * time.Millisecond)
		if after() != 1200*time.Millisecond {
			t.Errorf("after one of 2.4 s: %v", after())
		}
		stop(3 * time.Second)
		stop(time.Second)
		if after() != timeLeast {
			t.Errorf("after one of 1 s: %v", after())
		}
		if l.Few() != 0 || l.MayGoShort() || l.GoShort() {
			t.Error("over HTTP/3 it goes over many short ones")
		}
		if l.Stopped(time.Now(), idleMost, lived(10*time.Millisecond)); after() != timeLeast {
			t.Error("one that was idle tells something")
		}
		if back := New(l.Learned(), nil, nil).ByTime(); true {
			if d, _ := renews(back); d != timeLeast {
				t.Errorf("in the next run: %v", d)
			}
		}
	})
}

// One that went silent while another answers is gone by at once, and forgotten where it was the
// line that stood still.
func TestOneThatMayHaveBeenStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil).ByTime()
		_, _, changed := l.Renew()
		made := time.Now()
		l.Suspect(made, 0, 2*time.Second)
		if after, _ := renews(l); after != time.Second {
			t.Errorf("gone by after %v", after)
		}
		select {
		case <-changed:
		default:
			t.Error("whoever makes them anew is not told")
		}
		if l.Pardon(made); true {
			if after, _ := renews(l); after != 0 {
				t.Errorf("it answered again, and they are made anew after %v", after)
			}
		}
		l.Suspect(made, 0, 2*time.Second)
		l.Suspect(made.Add(time.Millisecond), 0, 100*time.Millisecond) // it hardly lived: nothing
		if l.Stopped(made, 0, lived(2*time.Second)); true {
			l.Pardon(made)
			if after, _ := renews(l); after != time.Second {
				t.Errorf("once it is known to have been stopped: %v", after)
			}
		}
		tcp := New(Learned{}, nil, nil)
		tcp.Suspect(made, 0, 2*time.Second)
		if after, _ := renews(tcp); after != 0 {
			t.Error("over TCP one is gone by before it is known to have been stopped")
		}
	})
}

// It is by the time since the last was stopped, not by how many were not, that one goes on for
// longer again; twice as long after each that was stopped at that. And one that is not, nor
// some after it, has the next go on for longer yet, until there is nothing to be made anew for.
func TestWhenOneGoesOnForLonger(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil).ByTime()
		after := func() time.Duration { d, _ := renews(l); return d }
		anew := func(for_ time.Duration) (n int) {
			for end := time.Now().Add(for_); time.Now().Before(end) && after() == timeLeast; n++ {
				time.Sleep(timeLeast)
				l.Anew()
			}
			return n
		}
		made := time.Now()
		time.Sleep(1400 * time.Millisecond)
		l.Stopped(made, 0, lived(1400*time.Millisecond))
		if anew(timeCalm - 2*time.Second); after() != timeLeast || l.Trying() {
			t.Fatalf("within %v one goes on for %v", timeCalm, after())
		}
		if anew(4 * time.Second); after() != grows*timeLeast || !l.Trying() {
			t.Fatalf("after %v the next goes on for %v", timeCalm, after())
		}
		made = time.Now()
		time.Sleep(1500 * time.Millisecond)
		if l.Stopped(made, 0, lived(1500*time.Millisecond)); after() != timeLeast || l.Trying() {
			t.Fatalf("it was stopped, and the next goes on for %v", after())
		}
		if anew(2*timeCalm - 2*time.Second); after() != timeLeast {
			t.Errorf("tried again too soon: %v", after())
		}
		anew(4 * time.Second)
		steps := 0
		for after() > 0 && steps < 100 {
			time.Sleep(after())
			l.Anew()
			steps++
		}
		if after() != 0 || l.Trying() || steps > 7*timeSteps {
			t.Errorf("with none stopped any more: %v, after %d", after(), steps)
		}
	})
}

// Where most are stopped though each is let go as soon as can be, that is of no use: they are
// left as they are for a while, and it is said so.
func TestWhereToMakeThemAnewIsOfNoUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New(Learned{}, nil, nil).ByTime()
		one := func(d time.Duration, stopped bool) {
			made := time.Now()
			time.Sleep(d)
			if stopped {
				l.Stopped(made, 0, lived(d))
			} else {
				l.Anew()
			}
		}
		one(1200*time.Millisecond, true)
		for range 4 {
			one(500*time.Millisecond, true)
			for range timeLately {
				one(timeLeast, false)
			}
		}
		if l.Useless() {
			t.Fatal("one now and then, and it is said to be of no use")
		}
		one(500*time.Millisecond, true)
		one(timeLeast, false)
		one(500*time.Millisecond, true)
		if l.Useless() {
			t.Fatal("two, and it is said to be of no use")
		}
		one(400*time.Millisecond, true)
		if after, _ := renews(l); after != 0 || !l.Useless() || l.NoShortFor() != 2*time.Minute {
			t.Fatalf("most were stopped: made anew after %v, of no use %v, for %v", after, l.Useless(), l.NoShortFor())
		}
		if one(1200*time.Millisecond, true); !l.Useless() {
			t.Error("one more, and it is of use")
		}
		time.Sleep(2 * time.Minute)
		if l.Useless() {
			t.Error("two minutes later it is of no use yet")
		}
		one(1200*time.Millisecond, true)
		if after, _ := renews(l); after != timeLeast {
			t.Errorf("then they are made anew after %v again", after)
		}
	})
}

// A way over HTTP/3 none of whose was stopped yet goes by the longest that another of its kind
// is let live.
func TestTheGuessByTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := NewKin(Learned{})
		of := func() *Limits { return New(Learned{}, nil, nil).Of(k, nil).ByTime() }
		a, b, c := of(), of(), of()
		time.Sleep(time.Minute)
		a.Stopped(time.Now().Add(-2*time.Second), 0, lived(2*time.Second))
		b.Stopped(time.Now().Add(-6*time.Second), 0, lived(6*time.Second))
		if after, _ := renews(c); after != 3*time.Second {
			t.Errorf("the guess is %v", after)
		}
		c.Anew()
		if after, _ := renews(c); after != 3*time.Second {
			t.Errorf("after one that was not stopped: %v", after)
		}
		if c.Stopped(time.Now().Add(-1600*time.Millisecond), 0, lived(1600*time.Millisecond)); true {
			if after, _ := renews(c); after != 800*time.Millisecond {
				t.Errorf("after one of its own was: %v", after)
			}
		}
	})
}
