// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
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

// The kinds of way: a session stage's type, and its form where that is
// another protocol on the wire; the forms of TLS are one kind.
func TestKindsOfWay(t *testing.T) {
	for _, tc := range []struct {
		kind string
		more map[string]any
		want string
	}{
		{"tls", map[string]any{"fragment": false}, "tls"},
		{"tls", map[string]any{"fragment": true}, "tls"},
		{"tls", map[string]any{"fragment": map[string]any{"name_only": true}}, "tls"},
		{"reality", nil, "reality"},
		{"quic", nil, "quic"},
		{"quic", map[string]any{"first": "stun"}, "quic·stun"},
		{"quic", map[string]any{"first": "dns"}, "quic·dns"},
		{"scrambled", nil, "scrambled"},
		{"scrambled", map[string]any{"first": "uneven"}, "scrambled·uneven"},
		{"xhttp", nil, "xhttp"},
		{"xhttp", map[string]any{"http3": true}, "xhttp·h3"},
		{"xhttp", map[string]any{"plain": true}, "xhttp·plain"},
		{"cdn", map[string]any{"fragment": false}, "cdn"},
		{"cdn", map[string]any{"fragment": false, "ech": map[string]any{"a.test": "AAAA"}}, "cdn·ech"},
		{"xhttp", map[string]any{"http3": true, "ech": map[string]any{"a.test": "AAAA"}}, "xhttp·h3-ech"},
		{"xhttp", map[string]any{"http3": true, "first": "stun"}, "xhttp·h3-stun"},
		{"xhttp", map[string]any{"http3": true, "first": "dns"}, "xhttp·h3-dns"},
		{"xhttp", map[string]any{"host": "a.test", "fragment": false}, "xhttp"},
		{"xhttp", map[string]any{"host": "a.test", "hello": map[string]any{"as": "decoy"}}, "xhttp·decoy"},
		{"cdn", map[string]any{"hello": map[string]any{"as": "oob"}}, "cdn·oob"},
		{"webrtc", nil, "webrtc"},
		{"webrtc", map[string]any{"relays": []any{map[string]any{"own": true}}}, "webrtc·relay"},
	} {
		if got := kindOf(steadyChain(t, tc.kind, "203.0.113.7:443", tc.more)); got != tc.want {
			t.Errorf("%s %v is of kind %q, not %q", tc.kind, tc.more, got, tc.want)
		}
		family := map[string]string{"cdn": "tls", "reality": "tls", "xhttp": "tls"}[tc.kind]
		if family == "" {
			family = tc.kind
		}
		if strings.HasPrefix(tc.want, "xhttp·h3") {
			family = "quic"
		}
		if got := familyOf(steadyChain(t, tc.kind, "203.0.113.7:443", tc.more)); got != family {
			t.Errorf("%s %v is of family %q, not %q", tc.kind, tc.more, got, family)
		}
	}
}

// A kind of way rests at an address when one of its ways is lost young
// twice in a row, or two of its forms once each within two minutes; every
// form of it there rests, no other kind, and not the address while another
// kind held there. Losses that do not count, a way that lived long, and a
// way that held, break nothing.
func TestKindsThatDoNotHold(t *testing.T) {
	ip := netip.MustParseAddr("203.0.113.30")
	chains := []config.Chain{
		steadyChain(t, "tls", "pl.example.org:443", nil),                                        // 0
		steadyChain(t, "tls", "pl.example.org:443", map[string]any{"fragment": true}),           // 1
		steadyChain(t, "webrtc", "pl.example.org:443", nil),                                     // 2
		steadyChain(t, "reality", "pl.example.org:8443", nil),                                   // 3
		steadyChain(t, "quic", "203.0.113.30:443", nil),                                         // 4
		steadyChain(t, "cdn", "cdn.example.org:443", map[string]any{"host": "cdn.example.org"}), // 5
	}
	var st steady
	now := time.Now()
	const net = "fixed 58224"
	lost := func(c config.Chain, at time.Time, lived time.Duration, counted bool) (rested, bool) {
		return st.news(net, c, transport.WayNews{Lost: true, Addr: ip, Lived: lived, Counted: counted, Err: errors.New("silent")}, at)
	}
	// Made: the host is learned to be the address.
	st.news(net, chains[2], transport.WayNews{Addr: ip}, now)
	if st.key(chains[0]) != ip.String() || st.key(chains[4]) != ip.String() || st.key(chains[5]) != "cdn.example.org" {
		t.Fatalf("keys: %q %q %q", st.key(chains[0]), st.key(chains[4]), st.key(chains[5]))
	}
	// Lost while the line may have been stalling: nothing.
	if _, ok := lost(chains[0], now, time.Second, false); ok || st.shaky(net, chains[0], now) {
		t.Fatal("a loss that does not count counted")
	}
	// Lost young once (its lanes together, one incident): shaky, not
	// resting.
	if _, ok := lost(chains[0], now, time.Second, true); ok {
		t.Fatal("a kind rested after one way lost young")
	}
	if _, ok := lost(chains[0], now.Add(time.Second), time.Second, true); ok {
		t.Fatal("a kind rested after one way's lanes were lost together")
	}
	if !st.shaky(net, chains[0], now) || st.kindRests(net, chains[0], now) {
		t.Fatal("after one incident: shaky, not resting")
	}
	// A way of the chain lost after it lived long breaks the row.
	lost(chains[0], now.Add(10*time.Second), time.Minute, true)
	if _, ok := lost(chains[0], now.Add(20*time.Second), time.Second, true); ok {
		t.Fatal("rested though a way of the chain lived long between")
	}
	// Twice in a row: tls rests at the address, in every form, and
	// nothing else; the address does not, WebRTC holding there.
	st.news(net, chains[2], transport.WayNews{Held: true, Addr: ip}, now.Add(25*time.Second))
	r, ok := lost(chains[0], now.Add(30*time.Second), 2*time.Second, true)
	if !ok || r.kind != "tls" || r.key != ip.String() || r.for_ != restFirst || r.addr {
		t.Fatalf("rested: %+v %v", r, ok)
	}
	later := now.Add(31 * time.Second)
	if !st.kindRests(net, chains[0], later) || !st.kindRests(net, chains[1], later) {
		t.Error("a form of the kind that rests does not rest")
	}
	for _, i := range []int{2, 3, 4, 5} {
		if st.kindRests(net, chains[i], later) || st.addrRests(net, chains[i], later) {
			t.Errorf("chain %d rests", i)
		}
	}
	if !st.leave(net, chains[0], later) || st.leave(net, chains[2], later) {
		t.Error("the session is to leave the kind that rests, and only it")
	}
	if !st.kindHeld(net, chains[2], later) || st.kindHeld(net, chains[3], later) || !st.youngHere(net, chains[1]) || st.youngHere(net, chains[2]) {
		t.Error("what held, and what was lost young, here")
	}
	// Two forms of another kind, once each: it rests too; and with two
	// kinds resting, the address does not, WebRTC having held there.
	lost(chains[3], later, time.Second, true)
	if r, ok := lost(chains[4], later.Add(5*time.Second), time.Second, true); ok {
		t.Fatalf("one way of quic rested it: %+v", r)
	}
	q := steadyChain(t, "quic", "203.0.113.30:443", map[string]any{"ports": "443-450"})
	if r, ok := lost(q, later.Add(10*time.Second), time.Second, true); !ok || r.kind != "quic" || r.addr {
		t.Fatalf("two forms of quic lost young: %+v %v", r, ok)
	}
	// On a network where nothing held at the address, two kinds resting
	// rest the address.
	const other = "mobile 432-11"
	for _, c := range []config.Chain{chains[0], chains[0], chains[3], chains[3]} {
		now = now.Add(10 * time.Second)
		r, ok = st.news(other, c, transport.WayNews{Lost: true, Addr: ip, Lived: time.Second, Counted: true}, now)
	}
	if !ok || !r.addr || !st.addrRests(other, chains[2], now) {
		t.Errorf("two kinds resting where nothing held: the address does not rest: %+v %v", r, ok)
	}
	// Each rest twice as long as the one before.
	back := later.Add(restFirst + time.Minute)
	if st.kindRests(net, chains[0], back) {
		t.Fatal("still resting after its time")
	}
	lost(chains[1], back, time.Second, true)
	if r, ok := lost(chains[1], back.Add(10*time.Second), time.Second, true); !ok || r.for_ != 2*restFirst {
		t.Errorf("rested again: %+v %v", r, ok)
	}
}

// A network where ways keep being lost, whatever their address and kind,
// is unsteady after three counted losses of ways that lived less than five
// minutes within ten (lanes lost together being one), and is again calm
// ten minutes after the last; ways that lived longer, losses that do not
// count, or another network's, do not count.
func TestUnsteadyNetwork(t *testing.T) {
	var st steady
	now := time.Now()
	c := steadyChain(t, "tls", "203.0.113.7:443", nil)
	lost := func(network string, at time.Time, lived time.Duration, counted bool) {
		st.news(network, c, transport.WayNews{Lost: true, Lived: lived, Counted: counted, Err: errors.New("silent")}, at)
	}
	lost("wifi", now, 40*time.Second, true)
	lost("wifi", now.Add(time.Second), 40*time.Second, true) // its other lane
	lost("wifi", now.Add(time.Minute), 3*time.Minute, true)
	lost("wifi", now.Add(90*time.Second), 3*time.Minute, false) // the line stalled: not counted
	lost("wifi", now.Add(2*time.Minute), 30*time.Minute, true)  // lived long: not counted
	lost("other", now.Add(2*time.Minute), time.Second, true)
	if st.unsteady("wifi", now.Add(2*time.Minute)) {
		t.Fatal("unsteady after two losses")
	}
	lost("wifi", now.Add(3*time.Minute), 2*time.Minute, true)
	if !st.unsteady("wifi", now.Add(3*time.Minute)) {
		t.Fatal("not unsteady after three")
	}
	if st.unsteady("other", now.Add(3*time.Minute)) {
		t.Error("another network unsteady")
	}
	// One more loss while unsteady keeps it so ten minutes from then.
	lost("wifi", now.Add(10*time.Minute), time.Minute, true)
	if !st.unsteady("wifi", now.Add(19*time.Minute)) {
		t.Error("calm too soon")
	}
	if st.unsteady("wifi", now.Add(20*time.Minute+time.Second)) {
		t.Error("not calm ten minutes after the last loss")
	}
}
