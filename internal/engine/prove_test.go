// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/relay"
)

// again connects the bench's engine anew, as if nothing was known of its
// ways, in the order the link has them.
func (b *kindsBench) again(t *testing.T) {
	t.Helper()
	if err := b.e.Disconnect(b.ctx); err != nil {
		t.Fatal(err)
	}
	b.e.freshTallies.mu.Lock()
	b.e.freshTallies.nets, b.e.freshTallies.loaded = map[string]map[string]*Tally{}, true
	b.e.freshTallies.mu.Unlock()
	b.e.steady.mu.Lock()
	b.e.steady.nets = nil
	b.e.steady.mu.Unlock()
	b.e.untold.mu.Lock()
	b.e.untold.list, b.e.untold.made = nil, nil
	b.e.untold.mu.Unlock()
	b.connect(t)
}

// told are the tries of a way kept to be told, or told already, by fate.
func (b *kindsBench) fates(way string) (fates []relay.Try) {
	b.e.untold.mu.Lock()
	defer b.e.untold.mu.Unlock()
	for _, u := range b.e.untold.list {
		if u.Try.Way == way {
			fates = append(fates, u.Try)
		}
	}
	return fates
}

// A network lets the first 20 KB of each TLS connection through, and then
// nothing: it connects, is not taken, and is counted and told as choked, with
// what went and came on it; the way taken is another, filled whole.
func TestAWayThatIsStoppedAtOnceIsNotTaken(t *testing.T) {
	was := tellEvery
	setKnobs(func() { tellEvery = time.Hour })
	t.Cleanup(func() { setKnobs(func() { tellEvery = was }) })
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	b.tls.most.Store(20 << 10)
	began := time.Now()
	b.again(t)
	took, st := time.Since(began), b.e.Status()
	t.Logf("connected over %s after %v", st.Chain, took.Round(100*time.Millisecond))
	if st.Chain == b.tlsStages {
		t.Fatal("connected over the way that is stopped")
	}
	if took > 6*time.Second {
		t.Errorf("connected only after %v", took)
	}
	if !carriedFill(b.e.out.active()) {
		t.Error("the way taken was not filled")
	}
	tls := b.p.Chains[b.tlsAt]
	waitFor(t, 10*time.Second, "TLS counted as stopped", func() bool { return b.e.tally("test", tls, time.Now()).Young > 0 })
	at := slices.IndexFunc(b.fates("tls"), func(tr relay.Try) bool { return tr.Fate == relay.FateChoked })
	if at < 0 {
		t.Fatalf("TLS was not told as choked: %+v", b.fates("tls"))
	}
	if tr := b.fates("tls")[at]; !tr.OK || len(tr.Packets) != 2 || tr.Packets[1] == 0 || tr.KB[1] > 24 || tr.Phases["up"] == 0 {
		t.Errorf("told as %+v", tr)
	}
	for _, tr := range b.fates("tls") {
		if tr.Fate == relay.FateHealthy {
			t.Errorf("told as healthy too: %+v", tr)
		}
	}
}

// Every way stopped after its first 20 KB, and none over DNS: the engine
// connects all the same, over one made again each time it is stopped, and
// what is asked is answered. A connection has some 10 KB left after its
// handshake, for the 2.5 s it takes to see it stopped: asked every 300 ms,
// that is not enough, and what waits crowds out what is new.
func TestEveryWayStoppedAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	for _, w := range []*lineWay{b.tls, b.x, b.ssh} {
		w.most.Store(20 << 10)
	}
	began := time.Now()
	b.again(t)
	t.Logf("connected over %s after %v", b.e.Status().Chain, time.Since(began).Round(100*time.Millisecond))
	if answered, asked := b.askEvery(600*time.Millisecond, 20*time.Second); answered < asked/2 {
		t.Errorf("%d of %d asked were answered", answered, asked)
	} else {
		t.Logf("%d of %d asked were answered", answered, asked)
	}
}

// The line stalls as the way in use is being connected over: the way that
// came up and went silent is not blamed, and the user is not told that the
// connection carries while nothing does.
func TestAStallWhileConnectingBlamesNoWay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	ways := []*lineWay{b.tls, b.x, b.ssh}
	go func() {
		// Within the first bytes of the first way made.
		for n := b.tls.made.Load(); b.tls.made.Load() == n; {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(3 * time.Millisecond)
		stallFor(5*time.Second, ways...)
	}()
	b.again(t)
	time.Sleep(8 * time.Second)
	for i, c := range b.p.Chains {
		if tl := b.e.tally("test", c, time.Now()); tl.Young > 0 {
			t.Errorf("chain %d is counted as stopped by a line that stalled: %+v", i, tl)
		}
	}
	for _, way := range []string{"tls", "xhttp", "ssh"} {
		for _, tr := range b.fates(way) {
			if tr.Fate == relay.FateChoked {
				t.Errorf("told as choked: %+v", tr)
			}
		}
	}

	// Connected: said to be stalled while the line is, and not after.
	b.fetch(t, 200<<10)
	b.askBeside(12 * time.Second)
	stallFor(9*time.Second, ways...)
	waitFor(t, 6*time.Second, "said to be stalled", func() bool { return b.e.Status().Stalled })
	waitFor(t, 12*time.Second, "said to carry again", func() bool { return !b.e.Status().Stalled })
}

// A ping tells a way that carries from one that only connects.
func TestAPingTellsAChokedWay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer page.Close()
	b := newKindsBench(t, ctx, 0, true)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	b.tls.most.Store(20 << 10)
	r, err := b.e.Ping(ctx, []config.Profile{b.p}, PingOptions{URL: page.URL, Ways: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range r[0].Ways {
		want := WayPing{Way: w.Way, MS: w.MS, Health: "healthy"}
		switch w.Way {
		case b.tlsAt:
			want = WayPing{Way: w.Way, Reason: "choked", Health: "choked"}
		case b.dnsAt:
			want.Health = ""
		}
		if w != want || w.Reason == "" && w.MS == 0 {
			t.Errorf("way %d: %+v", w.Way, w)
		}
	}
	r, err = b.e.Ping(ctx, []config.Profile{b.p}, PingOptions{URL: page.URL})
	if err != nil || r[0].MS == 0 || r[0].Health != "healthy" {
		t.Errorf("the profile: %+v, %v", r, err)
	}
}

// Disconnected seconds after it connected, the server hears the next time
// that the way stayed healthy, with how long it lived and what it carried.
func TestTheFateOfAWayLetGoSoon(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := newKindsBench(t, ctx, 0, false)
	b.fetch(t, 300<<10)
	if err := b.e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	var fates []relay.Try
	waitFor(t, 5*time.Second, "TLS told of", func() bool { fates = b.fates("tls"); return len(fates) > 0 })
	if tr := fates[0]; len(fates) != 1 || !tr.OK || tr.Fate != relay.FateHealthy || tr.LivedMS == 0 || len(tr.KB) != 2 || tr.KB[1] < 300 || tr.Phases["up"] == 0 {
		t.Errorf("told as %+v", fates)
	}
}
