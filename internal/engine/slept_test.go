// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// asleep has the device sleep for d, for this test alone, and wake now; 0: it does not.
func asleep(t *testing.T, d time.Duration) {
	awake.Pretend(d)
	t.Cleanup(func() { awake.Pretend(0) })
}

// choked counts the tries told of as choked, of every kind of way.
func (b *kindsBench) choked() (n int) {
	for _, way := range []string{"tls", "xhttp", "ssh"} {
		for _, tr := range b.fates(way) {
			if tr.Fate == relay.FateChoked {
				n++
			}
		}
	}
	return n
}

// blamed are the ways held to have failed, or to have been stopped young.
func (b *kindsBench) blamed() (n int) {
	for _, c := range b.p.Chains {
		if tl := b.e.tally("test", c, time.Now()); tl.Failed > 0 || tl.Young > 0 {
			n++
		}
	}
	return n
}

// A phone sleeps for a while, and none of the connections it had is there any more once it is
// awake: what is asked then is answered over others, of the same ways, and nothing is held
// against any kind of way, nor told as choked. The same on a device that was awake is the
// network's doing, and counts.
func TestADeviceThatSleptBlamesNoWay(t *testing.T) {
	was := tellEvery
	setKnobs(func() { tellEvery = time.Hour })
	t.Cleanup(func() { setKnobs(func() { tellEvery = was }) })
	for _, slept := range []time.Duration{100 * time.Second, 20 * time.Second, 0} {
		t.Run(slept.String(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			b := newKindsBench(t, ctx, 0, false)
			chain := b.e.Status().Chain
			b.fetch(t, 200<<10)
			time.Sleep(4 * time.Second) // the ways kept beside it are up
			if n, m := b.blamed(), b.choked(); n+m > 0 {
				t.Fatalf("before: %d blamed, %d told as choked", n, m)
			}
			for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
				w.muteNow()
			}
			asleep(t, slept)
			began := time.Now()
			for !b.ask() {
				if ctx.Err() != nil {
					t.Fatal("nothing is answered any more")
				}
			}
			took := time.Since(began)
			t.Logf("slept for %v: answered after %v over %s", slept, took.Round(10*time.Millisecond), b.e.Status().Chain)
			if most := 1500 * time.Millisecond; slept >= time.Minute && took > most {
				t.Errorf("answered after %v, want within %v", took, most)
			}
			b.askFor(12 * time.Second) // until what became of each is known
			n, m := b.blamed(), b.choked()
			if slept > 0 && (n+m > 0 || b.e.Status().Chain != chain) {
				t.Errorf("slept for %v: %d blamed, %d told as choked, over %s, not %s", slept, n, m, b.e.Status().Chain, chain)
			}
			if slept == 0 && (n == 0 || m == 0) {
				t.Errorf("stopped by the network: %d blamed, %d told as choked", n, m)
			}
		})
	}
}

// Another connection made in the place of a way that says its own small words alone tells
// nothing of the network where the device slept since, however lately the last of them came by
// its own clock.
func TestAWayThatWasSleptThroughIsNotTheNetworks(t *testing.T) {
	for _, tc := range []struct {
		slept       time.Duration
		begun, made time.Duration // before it went to sleep; less than 0, after it woke
	}{{0, 5 * time.Minute, 5 * time.Minute}, {10 * time.Second, 5 * time.Minute, 5 * time.Minute}, {10 * time.Second, time.Second, -time.Second}} {
		ch, h := heardChain(t)
		slept, now := tc.slept, time.Now()
		h.say(transport.OwnWay{Begun: now.Add(-tc.begun), Made: now.Add(-tc.made), Heard: now.Add(max(-2*time.Second, -tc.made))}, false)
		asleep(t, slept)
		counted := 0
		answered := watchNotes{stopped: func(transport.OwnWay) { counted++ }}.instead(ch)
		now = time.Now()
		h.say(transport.OwnWay{Made: now, Heard: now}, false)
		if answered(); (counted == 0) != (slept > 0) || h.fresh != 1 {
			t.Errorf("slept for %v: counted as stopped %d times, another connection made %d times", slept, counted, h.fresh)
		}
	}
}

// A way that is made as the device goes to sleep proves nothing: it is not said to be stopped,
// nor to carry nothing, and counts neither with this device nor with the server.
func TestAWayBeingProvedAsTheDeviceSleeps(t *testing.T) {
	for _, slept := range []time.Duration{0, 10 * time.Second} {
		ch, h := heardChain(t)
		now := time.Now()
		h.prove(transport.Proof{Asked: transport.ProofSize, Came: 9 << 10, Begun: now.Add(-2 * time.Second), Made: now.Add(-time.Second), Heard: now, Due: true, Count: wire.Count{PacketsDown: 8}})
		h.say(transport.OwnWay{Made: now.Add(-time.Second), Heard: now, Silent: time.Second}, false)
		asleep(t, slept)
		e := New(Config{Memory: &keptMemory{}})
		p, err := e.probeAndProve(context.Background(), ch, []string{"127.0.0.1:1"}, nil)
		if want := map[bool]error{false: errChoked, true: errSlept}[slept > 0]; !errors.Is(err, want) || errors.Is(err, errCarriesNothing) || (p.health == choked) != (slept == 0) {
			t.Errorf("slept for %v: %v, %+v", slept, err, p)
		}
	}

	e, s := New(Config{Memory: &keptMemory{}}), &session{settings: config.DefaultSettings()}
	chains := []config.Chain{novraChain(t, "tls", nil), novraChain(t, "reality", nil)}
	now := time.Now()
	e.noteRace("test", chains, -1, []failureOf{{0, errSlept}, {1, io.EOF}}, now)
	for i, failed := range []int{0, 1} {
		if tl := e.tally("test", chains[i], now); (tl.Failed > 0) != (failed > 0) {
			t.Errorf("chain %d: %+v, want %d failed", i, tl, failed)
		}
		e.keepTry(s, "test", chains[i], attempt{err: []error{errSlept, io.EOF}[i]})
		if n := len(e.takeTries(chains[i].Peer(), "test", now)); n != failed {
			t.Errorf("chain %d: %d tries to be told, want %d", i, n, failed)
		}
	}
}
