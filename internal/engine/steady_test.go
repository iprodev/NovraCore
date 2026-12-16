// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// steadyChain is a chain of a Novra server's: kind of way, where to.
func steadyChain(t *testing.T, kind, server string, more map[string]any) config.Chain {
	t.Helper()
	o := map[string]any{"type": kind, "server_key": "s", "user_key": "u"}
	if server != "" {
		o["server"] = server
	}
	for k, v := range more {
		o[k] = v
	}
	raw, _ := json.Marshal(o)
	var st config.Stage
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	var exit, carrier config.Stage
	json.Unmarshal([]byte(`{"type":"relay"}`), &exit)
	json.Unmarshal([]byte(`{"type":"direct"}`), &carrier)
	return config.Chain{Exit: exit, Session: &st, Carrier: carrier}
}

// Ways lost young, by address: two incidents rest the address, losses a
// moment apart are one incident, a host learned to be an address is that
// address; the chains to it go last, and the session moves to another
// address, another kind of way to the same, and over DNS last.
func TestWaysThatDoNotHold(t *testing.T) {
	ip := netip.MustParseAddr("57.128.222.30")
	chains := []config.Chain{
		steadyChain(t, "reality", "pl.example.org:8443", nil),                                   // 0
		steadyChain(t, "xhttp", "pl.example.org:2053", nil),                                     // 1
		steadyChain(t, "quic", "57.128.222.30:443", nil),                                        // 2
		steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org"}), // 3
		steadyChain(t, "tls", "pl.example.org:443", nil),                                        // 4
		steadyChain(t, "tls", "pl.example.org:443", map[string]any{"fragment": true}),           // 5
	}
	var st steady
	now := time.Now()
	const net = "mobile 432-11"
	lost := func(c config.Chain, at time.Time, lived time.Duration) (rested, bool) {
		return st.news(net, c, transport.WayNews{Lost: true, Addr: ip, Lived: lived, Err: errors.New("silent")}, at)
	}
	// Made: the host is learned to be the address.
	st.news(net, chains[0], transport.WayNews{Addr: ip}, now)
	if st.key(chains[1]) != ip.String() || st.key(chains[2]) != ip.String() || st.key(chains[3]) != "cdn.example.org" {
		t.Fatalf("keys: %q %q %q", st.key(chains[1]), st.key(chains[2]), st.key(chains[3]))
	}
	// A way that lived long does not count.
	if _, ok := lost(chains[0], now, time.Minute); ok || st.shaky(net, chains[0], now) {
		t.Fatal("a way that held counted")
	}
	// Two lanes lost together: one incident.
	if _, ok := lost(chains[0], now, 4*time.Second); ok {
		t.Fatal("rested after one incident")
	}
	if _, ok := lost(chains[0], now.Add(time.Second), 4*time.Second); ok {
		t.Fatal("rested after one incident, its lanes lost together")
	}
	if !st.shaky(net, chains[0], now) || st.resting(net, chains[0], now) {
		t.Fatal("after one incident: shaky, not resting")
	}
	// Another kind to the same address, seconds later: the address rests.
	r, ok := lost(chains[1], now.Add(6*time.Second), 3*time.Second)
	if !ok || r.key != ip.String() || r.for_ != restFirst {
		t.Fatalf("rested: %+v %v", r, ok)
	}
	later := now.Add(7 * time.Second)
	for _, i := range []int{0, 1, 2, 4, 5} {
		if !st.resting(net, chains[i], later) {
			t.Errorf("chain %d does not rest", i)
		}
	}
	if st.resting(net, chains[3], later) || st.resting("wifi 192.168.1.0", chains[0], later) {
		t.Error("another address, or another network, rests")
	}
	if !st.leave(net, chains[0], later) {
		t.Error("the session stays on a chain whose ways do not hold")
	}
	if st.leave(net, chains[4], later) {
		t.Error("a chain not lost young is to be left")
	}
	// Moved to: the other address, then one of each kind not lost
	// young to the rested one, in the profile's order.
	if got := st.moveOrder(net, chains, 0, later); !slices.Equal(got, []int{3, 2, 4}) {
		t.Errorf("moved to, in order: %v", got)
	}
	first, rest := st.split(net, chains, []int{0, 1, 2, 3, 4, 5}, later)
	if !slices.Equal(first, []int{3}) || !slices.Equal(rest, []int{0, 1, 2, 4, 5}) {
		t.Errorf("tried first %v, then %v", first, rest)
	}
	// It rests for its time, twice as long the next time.
	if st.resting(net, chains[0], later.Add(restFirst)) {
		t.Error("still resting after its time")
	}
	back := later.Add(restFirst + steadyWindow)
	lost(chains[4], back, time.Second)
	r, ok = lost(chains[4], back.Add(10*time.Second), time.Second)
	if !ok || r.for_ != 2*restFirst {
		t.Errorf("rested again: %+v %v", r, ok)
	}
}

// A network where ways keep being lost, whatever their address and kind,
// is unsteady after three losses of ways that lived less than five
// minutes within ten (lanes lost together being one), and is again calm
// ten minutes after the last; ways that lived longer, or another
// network's, do not count.
func TestUnsteadyNetwork(t *testing.T) {
	var st steady
	now := time.Now()
	c := steadyChain(t, "tls", "203.0.113.7:443", nil)
	lost := func(network string, at time.Time, lived time.Duration) {
		st.news(network, c, transport.WayNews{Lost: true, Lived: lived, Err: errors.New("silent")}, at)
	}
	lost("wifi", now, 40*time.Second)
	lost("wifi", now.Add(time.Second), 40*time.Second) // its other lane
	lost("wifi", now.Add(time.Minute), 3*time.Minute)
	lost("wifi", now.Add(2*time.Minute), 30*time.Minute) // lived long: not counted
	lost("other", now.Add(2*time.Minute), time.Second)
	if st.unsteady("wifi", now.Add(2*time.Minute)) {
		t.Fatal("unsteady after two losses")
	}
	lost("wifi", now.Add(3*time.Minute), 2*time.Minute)
	if !st.unsteady("wifi", now.Add(3*time.Minute)) {
		t.Fatal("not unsteady after three")
	}
	if st.unsteady("other", now.Add(3*time.Minute)) {
		t.Error("another network unsteady")
	}
	// One more loss while unsteady keeps it so ten minutes from then.
	lost("wifi", now.Add(10*time.Minute), time.Minute)
	if !st.unsteady("wifi", now.Add(19*time.Minute)) {
		t.Error("calm too soon")
	}
	if st.unsteady("wifi", now.Add(20*time.Minute+time.Second)) {
		t.Error("not calm ten minutes after the last loss")
	}
}
