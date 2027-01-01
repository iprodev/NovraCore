// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// The name that worked last goes first, then those not known, as they come,
// then those that failed, the longest ago first, until that is long ago.
func TestNamesAreTriedInTurn(t *testing.T) {
	names := []string{"a.test", "b.test", "c.test", "d.test"}
	k := NewKnown(Kept{}, nil, nil)
	is := func(when string, want ...string) {
		t.Helper()
		if got := k.Order(names); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", when, got, want)
		}
	}
	// Each at a time of its own: a clock may stand still for some milliseconds,
	// as Windows' does.
	told := func(tell func(string), name string) {
		tell(name)
		for at := time.Now().Round(0); !time.Now().Round(0).After(at); {
			time.Sleep(time.Millisecond)
		}
	}
	is("nothing known", names...)
	told(k.Failed, "a.test")
	is("the first failed", "b.test", "c.test", "d.test", "a.test")
	told(k.Failed, "b.test")
	told(k.Worked, "d.test")
	is("the last worked", "d.test", "c.test", "a.test", "b.test")
	told(k.Failed, "d.test")
	is("and failed once, as one may for the line", "d.test", "c.test", "a.test", "b.test")
	told(k.Failed, "d.test")
	is("and twice in a row", "c.test", "a.test", "b.test", "d.test")
	told(k.Worked, "a.test")
	is("one that had failed works", "a.test", "c.test", "b.test", "d.test")
	if !slices.Equal(names, []string{"a.test", "b.test", "c.test", "d.test"}) {
		t.Error("the list itself was put in another order")
	}
	f := k.names.of["b.test"]
	f.Failed = f.Failed.Add(-failedFor)
	k.names.of["b.test"] = f
	is("one failed long ago", "a.test", "b.test", "c.test", "d.test")

	raw, _ := json.Marshal(k.Kept())
	var back Kept
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	k = NewKnown(back, nil, nil)
	is("after a restart, "+string(raw), "a.test", "b.test", "c.test", "d.test")
	var none *Known
	none.Failed("a.test")
	if !slices.Equal(none.Order(names), names) || none.Stops() || none.Rests() {
		t.Error("where nothing is learned names are not as they come")
	}
}

// What is ahead of a decoy inside the message goes through one router, and where nothing
// answers that through one more each time, whichever of several connections say so; what was
// answered stands until nothing answers twice in a row; and where nothing does through any
// number none goes for a while. It is told apart by network, kept between runs, and the same by
// every road; a system that may not send a decoy again is not taken to.
func TestThroughHowManyRoutersWhatIsAheadGoes(t *testing.T) {
	if was := mayCopy; true {
		t.Cleanup(func() { mayCopy = was })
	}
	synctest.Test(t, func(t *testing.T) {
		mayCopy = func() bool { return false }
		k := NewKnown(Kept{}, nil, nil)
		if k.SentAgain() || k.Inside() {
			t.Error("a decoy goes inside the message on a system that does not send one again")
		}
		mayCopy = func() bool { return true }
		if !k.SentAgain() || !k.Inside() || !k.Straight().Inside() {
			t.Fatal("none goes inside the message where the system sent one again")
		}
		is := func(when string, want int) {
			t.Helper()
			if n, err := k.Ahead(); n != want || (err != nil) != (want == 0) || k.Rests() != (want == 0) {
				t.Errorf("%s: %d routers, %v; want %d", when, n, err, want)
			}
		}
		is("at first", 1)
		for range 3 { // three addresses at once
			k.AheadFared(1, false)
		}
		is("nothing answered", 2)
		k.AheadFared(2, false)
		is("nor then", 3)
		k.AheadFared(3, true)
		k.AheadFared(3, false)
		is("once, after an answer", 3)
		raw, _ := json.Marshal(k.Kept())
		var back Kept
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		k = NewKnown(back, nil, nil)
		if !k.Inside() {
			t.Error("forgotten after a restart")
		}
		is("after a restart", 3)
		k.AheadFared(3, false)
		k.AheadFared(3, false)
		is("twice in a row", 4)
		for n := 4; n != 3; n = n%aheadRouters + 1 {
			is("one after another", n)
			k.AheadFared(n, false)
		}
		is("nothing answers through any number", 0)
		time.Sleep(restsFor)
		is("a while later", 1)
		time.Sleep(copiedFor)
		if k.Inside() {
			t.Error("it stands for good")
		}
		var none *Known
		if none.Inside() || none.SentAgain() {
			t.Error("where nothing is learned a decoy goes inside the message")
		}
	})
}

// How far a server is stands for a while, for its neighbours too; each decoy
// that arrives has the next go less far, and it measured anew, in full; and where
// they arrive however far they go none goes for a while.
func TestHowFarADecoyGoes(t *testing.T) {
	at := netip.MustParseAddr("203.0.113.7")
	near := netip.MustParseAddr("203.0.113.200")
	known := func(far int) *Known {
		return NewKnown(Kept{Roads: map[string]Road{"203.0.113.0/24": {Far: far, At: time.Now(), Less: lessFirst}}}, nil, nil)
	}
	synctest.Test(t, func(t *testing.T) {
		w := &way{far: 14, trip: 100 * time.Millisecond}
		ttl := func(k *Known, a netip.Addr) (int, error) { return k.ttl(t.Context(), w.dial, a, w.trip) }
		k := known(14)
		for _, a := range []netip.Addr{at, near} {
			if n, err := ttl(k, a); n != 12 || err != nil || w.count() > 0 {
				t.Errorf("%v: %d, %v, by %d connections", a, n, err, w.count())
			}
		}
		for want := 11; want >= 14-lessMost; want-- {
			k.Arrived(at, time.Now())
			before := w.count()
			if n, err := ttl(k, at); n != want || err != nil || w.count() != before+len(steps)+9 {
				t.Errorf("after one that arrived: %d, %v, by %d connections; want %d", n, err, w.count()-before, want)
			}
		}
		if k.Arrived(at, time.Now()); !k.Rests() {
			t.Error("they arrive, however far they go, and go on")
		}
		if _, err := ttl(k, at); !errors.Is(err, errRests) {
			t.Error(err)
		}
		// That a server is too near is known for as long as the program runs, and measured
		// again the next time: one kept from before may be wrong of all there are.
		w.moves(nearest - 1)
		k = NewKnown(Kept{}, nil, nil)
		for i := range 2 {
			before := w.count()
			if _, err := ttl(k, at); !errors.Is(err, errNear) || i > 0 && w.count() > before {
				t.Errorf("to a server %d routers away: %v, by %d connections", nearest-1, err, w.count()-before)
			}
		}
		w.moves(14)
		for _, kept := range []Kept{k.Kept(), {Roads: map[string]Road{"203.0.113.0/24": {Far: 1, At: time.Now(), Less: lessFirst}}}} {
			if len(kept.Roads) != 1 {
				t.Fatalf("kept %+v", kept)
			}
			if n, err := ttl(NewKnown(kept, nil, nil), at); n != 12 || err != nil {
				t.Errorf("one that was found to be %d away, in the next run: %d, %v", kept.Roads["203.0.113.0/24"].Far, n, err)
			}
		}
		rests := Kept{Roads: map[string]Road{"203.0.113.0/24": {At: time.Now(), Less: lessFirst, Rests: time.Now().Add(restsFor)}}}
		if _, err := ttl(NewKnown(rests, nil, nil), at); !errors.Is(err, ErrArrives) {
			t.Errorf("one where they arrive, in the next run: %v", err)
		}
		if n, err := ttl(known(nearest), at); n != nearest-lessFirst || err != nil {
			t.Errorf("to one %d away: %d, %v", nearest, n, err)
		}
		// There is nothing left to go less far by.
		w.moves(5)
		k = known(5)
		for range 2 {
			k.Arrived(at, time.Now())
			ttl(k, at)
		}
		if k.Rests() {
			t.Error("none goes any more, and one through one router was not tried")
		}
		if k.Arrived(at, time.Now()); !k.Rests() {
			t.Error("one that goes through one router arrives, and they go on")
		}
	})

	old := NewKnown(Kept{Roads: map[string]Road{"203.0.113.0/24": {Far: 14, At: time.Now().Add(-roadFor), Less: 3}, "192.0.2.0/24": {Far: 9}}}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // nothing is measured
	if _, err := old.TTL(ctx, &net.Dialer{}, netip.AddrPortFrom(at, 443), 0); err == nil {
		t.Error("what was measured long ago stands still")
	}
	if kept := old.Kept(); len(kept.Roads) != 0 || !kept.Empty() {
		t.Errorf("kept %+v", kept)
	}
	if r := roadOf(netip.MustParseAddr("2001:db8:12:34::1")); r != "2001:db8:12::/48" {
		t.Error(r)
	}
}

// Where nothing answers behind two in a row the next go one router nearer to the
// server, whose distance is measured anew, for a filter that is near it and saw none
// of them; where nothing answers behind two of these either, none goes for a while.
// One that is answered has both begin anew, and stays as near.
func TestDecoysThatNothingAnswersBehind(t *testing.T) {
	at := netip.MustParseAddr("203.0.113.7")
	synctest.Test(t, func(t *testing.T) {
		w := &way{far: 14, trip: 100 * time.Millisecond}
		var k *Known
		is := func(when string, want, conns int) {
			t.Helper()
			before := w.count()
			if n, err := k.ttl(t.Context(), w.dial, at, w.trip); n != want || err != nil || w.count() != before+conns {
				t.Errorf("%s: %d, %v, by %d connections; want %d by %d", when, n, err, w.count()-before, want, conns)
			}
		}
		fares := func(answered ...bool) {
			for _, a := range answered {
				went := time.Now()
				time.Sleep(AnswersWithin)
				k.Answered(at, went, a)
			}
		}
		for _, lately := range []bool{true, false} {
			k = NewKnown(Kept{}, nil, nil)
			is("at first", 12, 15)
			if lately {
				fares(false, true, false)
				is("one unanswered, answered, and unanswered", 12, 0)
				fares(false)
				is("two in a row", 13, 15)
				fares(false, true)
				is("one nearer to the server answered", 13, 0)
				fares(false)
				is("and one unanswered", 13, 0)
			} else {
				fares(false)
			}
			fares(false)
			is("and two", 13, 15)
			if fares(false); k.Rests() {
				t.Error("one more, and none goes: its name may have been stopped")
			}
			fares(false)
			rests, want := restsFor, errRests
			if lately {
				rests, want = restsFirst, ErrArrives // there alone
			}
			if _, err := k.ttl(t.Context(), w.dial, at, w.trip); !errors.Is(err, want) || k.Rests() == lately {
				t.Errorf("answered lately: %v; two more, and %v; the network rests: %v", lately, err, k.Rests())
			}
			time.Sleep(rests - time.Second)
			if _, err := k.ttl(t.Context(), w.dial, at, w.trip); !errors.Is(err, want) {
				t.Errorf("answered lately: %v; before that is over: %v", lately, err)
			}
			time.Sleep(time.Second)
			is("once that is over", 12, 15)
		}
	})
}

// The line stands still for a while, with nine connections under way behind decoys: whatever comes
// of them they are counted as one, and so are those that went as far as they did, though how far
// it is was measured anew meanwhile. After two hundred that were answered one stall, and a few more,
// have none go for no more than a moment.
func TestWhatStandsStillTogetherIsCountedOnce(t *testing.T) {
	at := netip.MustParseAddr("203.0.113.7")
	synctest.Test(t, func(t *testing.T) {
		w := &way{far: 14, trip: 100 * time.Millisecond}
		k := NewKnown(Kept{}, nil, nil)
		ttl := func() (int, error) { return k.ttl(t.Context(), w.dial, at, w.trip) }
		ttl()
		if k.Did(at) {
			t.Error("none was answered yet")
		}
		for range 200 {
			went := time.Now()
			time.Sleep(200 * time.Millisecond)
			k.Answered(at, went, true)
		}
		if !k.Did(at) {
			t.Error("two hundred were answered")
		}
		for stall := range 3 {
			went := time.Now()
			time.Sleep(AnswersWithin)
			for range 5 {
				k.Arrived(at, went)
			}
			if n, err := ttl(); n != 11-stall || err != nil {
				t.Fatalf("after %d stalls: through %d routers, %v", stall+1, n, err)
			}
			for range 4 {
				k.Arrived(at, went) // it is known by now that they arrived
			}
			if n, err := ttl(); n != 11-stall || err != nil {
				t.Fatalf("those that went before it was measured anew were counted: %d, %v", n, err)
			}
			k.Answered(at, time.Now(), true)
		}
		// And where nothing at all comes.
		for range 3 {
			went := time.Now()
			time.Sleep(AnswersWithin)
			for range 9 {
				k.Answered(at, went, false)
			}
		}
		if n, err := ttl(); err != nil || k.Rests() {
			t.Fatalf("after three more: %d, %v", n, err)
		}
	})
}

// A server that was answered behind a decoy lately is left alone for a minute, where they arrive
// however few routers they go through, and for twice as long each time after that, up to as long
// as any other; and begins anew once that was long ago. It is kept, and says nothing of the others.
func TestAServerThatWasAnsweredLatelyRestsShortly(t *testing.T) {
	at, other := netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.51.100.7")
	synctest.Test(t, func(t *testing.T) {
		w := &way{far: 14, trip: 100 * time.Millisecond}
		k := NewKnown(Kept{}, nil, nil)
		ttl := func(a netip.Addr) (int, error) { return k.ttl(t.Context(), w.dial, a, w.trip) }
		arrive := func(a netip.Addr) {
			for range lessMost - lessFirst + 1 {
				if _, err := ttl(a); err != nil {
					t.Fatal(err)
				}
				k.Arrived(a, time.Now())
			}
		}
		rests := time.Minute
		for range 12 {
			if _, err := ttl(at); err != nil {
				t.Fatal(err)
			}
			k.Answered(at, time.Now(), true)
			arrive(at)
			if k.Rests() {
				t.Fatal("none goes on the network")
			}
			if raw, err := json.Marshal(k.Kept()); err != nil {
				t.Fatal(err)
			} else {
				var kept Kept
				json.Unmarshal(raw, &kept)
				k = NewKnown(kept, nil, nil) // the next run
			}
			time.Sleep(rests - time.Second)
			if _, err := ttl(at); !errors.Is(err, ErrArrives) {
				t.Errorf("within %v: %v", rests, err)
			}
			if n, err := ttl(other); n != 12 || err != nil {
				t.Errorf("to another: %d, %v", n, err)
			}
			time.Sleep(time.Second)
			if n, err := ttl(at); n != 12 || err != nil {
				t.Errorf("after %v: %d, %v", rests, n, err)
			}
			rests = min(2*rests, restsFor)
		}
		k.Answered(at, time.Now(), true)
		time.Sleep(restsFor)
		ttl(at)
		k.Answered(at, time.Now(), true)
		arrive(at)
		time.Sleep(time.Minute)
		if _, err := ttl(at); err != nil {
			t.Errorf("it is the first time in a long while: %v", err)
		}
		// One where none was answered for that long is as any other.
		time.Sleep(restsFor)
		k.Answered(other, time.Now(), true)
		arrive(at)
		time.Sleep(restsFor - time.Second)
		if _, err := ttl(at); !errors.Is(err, ErrArrives) {
			t.Errorf("one that they always arrive at: %v", err)
		}
	})
}

// eight is as many addresses of a CDN, each in a network of its own, and how far
// each is.
type eight struct {
	ways map[netip.Addr]*way
	list []netip.Addr
}

func newEight(trip time.Duration, far ...int) *eight {
	e := &eight{ways: map[netip.Addr]*way{}}
	for i, f := range far {
		a := netip.AddrFrom4([4]byte{198, 51, byte(100 + i), 7})
		e.list = append(e.list, a)
		e.ways[a] = &way{far: f, trip: trip}
	}
	return e
}

// begun is how many connections were begun, and how many at the most in any second.
func (e *eight) begun() (all, most int) {
	var at []time.Time
	for _, w := range e.ways {
		w.mu.Lock()
		at = append(at, w.at...)
		w.mu.Unlock()
	}
	slices.SortFunc(at, time.Time.Compare)
	for i, from := range at {
		n := 0
		for _, t := range at[i:] {
			if t.Sub(from) < time.Second {
				n++
			}
		}
		most = max(most, n)
	}
	return len(at), most
}

// Of a CDN's addresses that are tried a moment apart the first is measured in full,
// and the others then compared with it, by three connections each; one that is not
// as far is measured by itself. No decoy goes as far as its server. (In v0.89.0 each
// was measured by itself, all at once, with 32.)
func TestAddressesAreComparedWithTheFirst(t *testing.T) {
	for _, tc := range []struct {
		name       string
		far        []int
		all, inSec int
	}{
		{"all as far", []int{13, 13, 13, 13, 13, 13, 13, 13}, 15 + 7*3, 30},
		{"a router more or less", []int{13, 12, 14, 13, 12, 13, 14, 12}, 15 + 7*3, 30},
		{"one is farther", []int{13, 12, 13, 16, 13, 12, 13, 13}, 2*15 + 7*3, 30},
		{"two are", []int{13, 13, 17, 13, 17, 13, 13, 12}, 2*15 + 8*3, 30},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := newEight(100*time.Millisecond, tc.far...)
				k := NewKnown(Kept{}, nil, nil)
				var all sync.WaitGroup
				began := time.Now()
				for i, a := range e.list {
					all.Go(func() {
						time.Sleep(time.Duration(i) * 160 * time.Millisecond)
						ttl, err := k.ttl(t.Context(), e.ways[a].dial, a, e.ways[a].trip)
						if err != nil || ttl >= tc.far[i] || ttl < tc.far[i]-3 {
							t.Errorf("a decoy to one %d away goes through %d, %v", tc.far[i], ttl, err)
						}
						if took := time.Since(began); i == 0 && took > time.Second {
							t.Errorf("the first was measured after %v", took)
						}
					})
				}
				all.Wait()
				if n, most := e.begun(); n > tc.all || most > tc.inSec {
					t.Errorf("%d connections, and %d in a second; want %d and %d at the most", n, most, tc.all, tc.inSec)
				}
				if took := time.Since(began); took > 3500*time.Millisecond {
					t.Errorf("all were measured after %v", took)
				}
			})
		})
	}
}

// Straight to a server and through a CDN it is measured one after the other too, and
// not compared: they are two places.
func TestOneIsMeasuredAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := newEight(100*time.Millisecond, 13, 13)
		k := NewKnown(Kept{}, nil, nil)
		var all sync.WaitGroup
		for i, k := range []*Known{k, k.Straight()} {
			all.Go(func() {
				if ttl, err := k.ttl(t.Context(), e.ways[e.list[i]].dial, e.list[i], 0); ttl != 11 || err != nil {
					t.Errorf("%d, %v", ttl, err)
				}
			})
		}
		all.Wait()
		if n, most := e.begun(); n != 30 || most > 15+len(steps) {
			t.Errorf("%d connections, %d in a second", n, most)
		}
	})
}

// Where every decoy to one address arrives, and another address answered behind one,
// none goes to that address alone, whichever came first; and that is kept.
func TestDecoysThatArriveAtOneAddress(t *testing.T) {
	for _, before := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			e := newEight(100*time.Millisecond, 13, 13, 13)
			var (
				mu   sync.Mutex
				kept Kept
				k    *Known
			)
			k = NewKnown(Kept{}, nil, func() { mu.Lock(); defer mu.Unlock(); kept = k.Kept() })
			ttl := func(k *Known, i int) (int, error) {
				return k.ttl(t.Context(), e.ways[e.list[i]].dial, e.list[i], 0)
			}
			for i := range 2 {
				if n, err := ttl(k, i); n != 11 || err != nil {
					t.Fatalf("%d: %d, %v", i, n, err)
				}
			}
			if before {
				k.Answered(e.list[0], time.Now(), true)
			}
			for range lessMost - lessFirst + 1 {
				if _, err := ttl(k, 1); err != nil {
					t.Fatal(err)
				}
				k.Arrived(e.list[1], time.Now())
			}
			if k.Rests() == before {
				t.Errorf("answered before %v, and the network rests: %v", before, k.Rests())
			}
			if !before {
				k.Answered(e.list[0], time.Now(), true) // one that was on its way
			}
			synctest.Wait()
			for when, k := range map[string]*Known{"at once": k, "after a restart": NewKnown(kept, nil, nil)} {
				if k.Rests() {
					t.Errorf("%s: no decoy goes on the network, for one address", when)
				}
				if _, err := ttl(k, 1); !errors.Is(err, ErrArrives) {
					t.Errorf("%s: to where they arrive: %v", when, err)
				}
				for _, i := range []int{0, 2} {
					if n, err := ttl(k, i); n != 11 || err != nil {
						t.Errorf("%s: to another: %d, %v", when, n, err)
					}
				}
			}
			time.Sleep(restsFor)
			if n, err := ttl(k, 1); n != 11 || err != nil {
				t.Errorf("once that is over: %d, %v", n, err)
			}
		})
	}
}

// The ways straight to a server know the names together with those through a CDN,
// and the rest by themselves: what is stopped on the one road, how far it is there,
// and that no decoy goes, say nothing of the other. Both are kept.
func TestStraightToAServerIsAnotherRoad(t *testing.T) {
	kept := func(k *Known) *Known {
		t.Helper()
		raw, err := json.Marshal(k.Kept())
		if err != nil {
			t.Fatal(err)
		}
		var back Kept
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatal(err)
		}
		return NewKnown(back, nil, nil)
	}
	k := NewKnown(Kept{}, nil, nil)
	if !k.Kept().Empty() || k.Kept().Straight != nil {
		t.Errorf("nothing was learned, and kept is %+v", k.Kept())
	}
	k.Straight().Stopped()
	k.Straight().Went("oob")
	for when, k := range map[string]*Known{"at once": k, "after a restart": kept(k)} {
		if k.Stops() || !k.Straight().Stops() || k.Goes() != "" || k.Straight().Goes() != "oob" {
			t.Errorf("%s: stopped straight to the server: through the CDN %v (%q), straight %v (%q)", when, k.Stops(), k.Goes(), k.Straight().Stops(), k.Straight().Goes())
		}
	}

	k = NewKnown(Kept{}, nil, nil)
	k.Stopped()
	k.Failed("a.test")
	k.Straight().Worked("b.test")
	k.restLocked("a test")
	if k.Straight().Stops() || k.Straight().Rests() || !k.Rests() {
		t.Error("what is stopped at the CDN holds straight to the server too")
	}
	names := []string{"a.test", "c.test", "b.test"}
	for when, k := range map[string]*Known{"at once": k, "after a restart": kept(k)} {
		for road, k := range map[string]*Known{"through a CDN": k, "straight": k.Straight()} {
			if got := k.Order(names); !slices.Equal(got, []string{"b.test", "c.test", "a.test"}) {
				t.Errorf("%s, %s: %q", when, road, got)
			}
		}
	}
	var none *Known
	if none.Straight() != nil {
		t.Error("where nothing is learned something is, straight")
	}
}
