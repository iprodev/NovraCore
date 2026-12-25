// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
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
	is("and failed after all", "c.test", "a.test", "b.test", "d.test")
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

// How far a server is stands for a while, for its neighbours too; each decoy
// that arrives has the next go less far; and where nothing answers it is
// measured anew, and then none goes for a while.
func TestHowFarADecoyGoes(t *testing.T) {
	at := netip.MustParseAddrPort("203.0.113.7:443")
	near := netip.MustParseAddrPort("203.0.113.200:443")
	ttl := func(k *Known, a netip.AddrPort) (int, error) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel() // nothing is measured
		return k.TTL(ctx, &net.Dialer{}, a)
	}
	known := func(far int) *Known {
		return NewKnown(Kept{Roads: map[string]Road{"203.0.113.0/24": {Far: far, At: time.Now(), Less: lessFirst}}}, nil, nil)
	}
	k := known(14)
	for _, a := range []netip.AddrPort{at, near} {
		if n, err := ttl(k, a); n != 12 || err != nil {
			t.Errorf("%v: %d, %v", a, n, err)
		}
	}
	if n, err := ttl(k, netip.MustParseAddrPort("192.0.2.7:443")); err == nil {
		t.Errorf("a decoy goes %d far to where that is not known", n)
	}
	for want := 11; want >= 14-lessMost; want-- {
		k.Arrived(at.Addr())
		if n, err := ttl(k, at); n != want || err != nil {
			t.Errorf("after one that arrived: %d, %v; want %d", n, err, want)
		}
	}
	if k.Arrived(at.Addr()); !k.Rests() {
		t.Error("they arrive, however far they go, and go on")
	}
	if _, err := ttl(k, at); !errors.Is(err, errRests) {
		t.Error(err)
	}
	if _, err := ttl(known(nearest-1), at); !errors.Is(err, errNear) {
		t.Errorf("to a server %d routers away: %v", nearest-1, err)
	}
	if n, err := ttl(known(nearest), at); n != nearest-lessFirst || err != nil {
		t.Errorf("to one %d away: %d, %v", nearest, n, err)
	}

	k = known(14)
	k.Answered(at.Addr(), false)
	k.Answered(at.Addr(), true)
	k.Answered(at.Addr(), false)
	if n, err := ttl(k, at); n != 12 {
		t.Errorf("one unanswered: %d, %v", n, err)
	}
	k.Answered(at.Addr(), false)
	if _, err := ttl(k, at); !errors.Is(err, errTooFar) && !errors.Is(err, context.Canceled) {
		t.Errorf("two unanswered in a row, and not measured anew: %v", err)
	}
	k.kept.Roads["203.0.113.0/24"] = Road{Far: 14, At: time.Now(), Less: lessFirst}
	k.Answered(at.Addr(), false)
	if k.Answered(at.Addr(), false); !k.Rests() {
		t.Error("two more, and decoys go on")
	}

	old := NewKnown(Kept{Roads: map[string]Road{"203.0.113.0/24": {Far: 14, At: time.Now().Add(-roadFor), Less: 3}, "192.0.2.0/24": {Far: 9}}}, nil, nil)
	if _, err := ttl(old, at); err == nil {
		t.Error("what was measured long ago stands still")
	}
	if kept := old.Kept(); len(kept.Roads) != 0 || !kept.Empty() {
		t.Errorf("kept %+v", kept)
	}
	if r := roadOf(netip.MustParseAddr("2001:db8:12:34::1")); r != "2001:db8:12::/48" {
		t.Error(r)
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
