// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/testpeer"
)

// Pinging: each profile is built alone and a page asked for through it;
// one that cannot be built did not answer; the connected one is asked
// through the tunnel in use, not built again; one that holds what it
// holds is left alone; one silent runs out of time.
func TestPing(t *testing.T) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer page.Close()
	w := newExitsForPing(page.Listener.Addr().String())
	e := running(t, w, nil)
	connected := profileHolding(map[string][]string{"a": {"device 1"}}, "a")
	connected.ID = "connected"
	if err := e.Connect(context.Background(), connected, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Builds()

	good := profileOf("b", "c")
	good.ID = "good"
	broken := profileOf("d")
	broken.ID = "broken"
	w.Break("d", true)
	sharing := profileHolding(map[string][]string{"e": {"device 1"}}, "e")
	sharing.ID = "sharing"
	silent := profileOf("f")
	silent.ID = "silent"
	w.Silence("f", true)
	off := profileOf("g", "h")
	off.ID = "off"
	off.Chains[0].Off, off.Chains[1].Off = true, true

	r, err := e.Ping(context.Background(), []config.Profile{connected, good, broken, sharing, silent, off}, PingOptions{URL: "http://ping.test/", Timeout: 700 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"connected": "", "good": "", "broken": "other", "sharing": "in_use", "silent": "timeout", "off": "no_way"}
	for _, got := range r {
		if got.Reason != want[got.ID] {
			t.Errorf("%s: %+v, want reason %q", got.ID, got, want[got.ID])
		}
		if (got.Reason == "") != (got.MS > 0) {
			t.Errorf("%s: %d ms with reason %q", got.ID, got.MS, got.Reason)
		}
	}
	built := strings.Fields(w.Builds())
	sort.Strings(built)
	if b := strings.Join(built, " "); b != "b d f" {
		t.Errorf("built %q: the connected profile was built again, one sharing its device was built, or one tried more than its first way", b)
	}
	if w.Open() != 1 {
		t.Errorf("%d exits open after: what ping built was not closed", w.Open())
	}

	if _, err := e.Ping(context.Background(), nil, PingOptions{URL: "ftp://x"}); err == nil {
		t.Error("an address that is not http taken")
	}
	if _, err := e.Ping(context.Background(), nil, PingOptions{Parallel: 100}); err == nil {
		t.Error("100 at once taken")
	}
}

func newExitsForPing(page string) *testpeer.Exits {
	w := testpeer.NewExits()
	w.Forward("ping.test:80", page)
	return w
}

// Pinging each way: every way of a profile timed on its own, the soonest
// named; a way over DNS is the soonest only when no other answered; the
// connected profile's way in use asked through the tunnel, its others
// built alone unless they hold what that way holds.
func TestPingWays(t *testing.T) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer page.Close()
	w := newExitsForPing(page.Listener.Addr().String())
	e := running(t, w, nil)

	three := profileOf("slow", "fast", "silent")
	three.ID = "three"
	w.Slow("slow", 300*time.Millisecond)
	w.Silence("silent", true)
	none := profileOf("x", "y")
	none.ID = "none"
	w.Break("x", true)
	w.Silence("y", true)

	r, err := e.Ping(context.Background(), []config.Profile{three, none}, PingOptions{URL: "http://ping.test/", Timeout: 800 * time.Millisecond, Ways: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := r[0]; got.Way == nil || *got.Way != 1 || got.MS <= 0 || len(got.Ways) != 3 || got.Ways[0].MS < 250 || got.Ways[2].Reason != "timeout" || got.Reason != "" {
		t.Errorf("three ways: %+v", got)
	}
	if got := r[1]; got.Way != nil || got.MS != 0 || got.Reason != "other" || len(got.Ways) != 2 {
		t.Errorf("none answered: %+v", got)
	}
	if w.Open() != 0 {
		t.Errorf("%d exits open after", w.Open())
	}

	// Connected over one of two ways: that one through the tunnel, the
	// other built alone; one holding the same is left alone.
	connected := profileHolding(map[string][]string{"a": {"key 1"}, "b": {"key 2"}, "c": {"key 1"}}, "a", "b", "c")
	connected.ID = "connected"
	if err := e.Connect(context.Background(), connected, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Builds()
	r, err = e.Ping(context.Background(), []config.Profile{connected}, PingOptions{URL: "http://ping.test/", Timeout: 800 * time.Millisecond, Ways: true})
	if err != nil {
		t.Fatal(err)
	}
	got := r[0]
	if len(got.Ways) != 3 || got.Ways[0].MS == 0 || got.Ways[1].MS == 0 || got.Ways[2].Reason != "in_use" || got.Way == nil {
		t.Errorf("the connected profile: %+v", got)
	}
	if b := w.Builds(); b != "b" {
		t.Errorf("built %q, want only the way not in use that holds nothing of it", b)
	}
}

// A way asked for is tried first, before the one remembered.
func TestConnectOverTheWayAsked(t *testing.T) {
	w := testpeer.NewExits()
	e := running(t, w, func(c *Config) { c.Memory = &memoryOf{} })
	p := profileOf("a", "b")
	if err := e.Connect(context.Background(), p, settingsFor(), ConnectOptions{First: p.Chains[1].Digest()}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Chain != "fake-b > direct" {
		t.Errorf("connected over %s", s.Chain)
	}
	if b := w.Builds(); b != "b" {
		t.Errorf("built %q", b)
	}
}

// A way over DNS is the soonest only when no other answered.
func TestSoonest(t *testing.T) {
	dns := config.Chain{Carrier: config.Stage{Type: "dns"}}
	tls := config.Chain{Carrier: config.Stage{Type: "direct"}}
	chains := []config.Chain{dns, tls, tls}
	for _, c := range []struct {
		ways []WayPing
		want int
	}{
		{[]WayPing{{Way: 0, MS: 10}, {Way: 1, MS: 300}, {Way: 2, MS: 200}}, 2},
		{[]WayPing{{Way: 0, MS: 10}, {Way: 1}, {Way: 2}}, 0},
		{[]WayPing{{Way: 0}, {Way: 1, MS: 50}, {Way: 2, MS: 60}}, 1},
		{[]WayPing{{Way: 0}, {Way: 1}, {Way: 2}}, -1},
	} {
		if got := soonest(chains, c.ways); got != c.want {
			t.Errorf("%+v: %d, want %d", c.ways, got, c.want)
		}
	}
}
