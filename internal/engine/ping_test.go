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
