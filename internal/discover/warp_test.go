// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

func warpChain(exitType, options string) config.Chain {
	return config.Chain{Exit: config.Stage{Type: exitType, Options: json.RawMessage(options)}, Carrier: config.Stage{Type: "direct"}}
}

func mustWARP(t *testing.T, c config.Chain) WARP {
	t.Helper()
	w, err := WARPOf(c)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// What a chain says of how it reaches WARP is read; one that reaches it through
// something else, or by a name, or is not WARP's, has nothing to be found.
func TestWARPOfAChain(t *testing.T) {
	for _, tc := range []struct {
		c    config.Chain
		kind places.Kind
		way  string
		own  bool
	}{
		{warpChain(exit.WarpMASQUEName, `{"endpoint":"192.0.2.1:443"}`), places.HTTP3, "after a call's first packets (stun)", false},
		{warpChain(exit.WarpMASQUEName, `{"endpoint":"192.0.2.1:443","noise":{"count":0},"no_sni":true}`), places.HTTP3, "no name", true},
		{warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443"}`), places.HTTP2, "as WARP's own client", false},
		{warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443","sni":"a.example.test"}`), places.HTTP2, "the name a.example.test", true},
		{warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443","fragment":{}}`), places.HTTP2, "in pieces of 8 to 64 bytes", true},
		{warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408"}`), places.WireGuard, "after a call's first packets (stun)", false},
		{warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408","noise":{"count":0}}`), places.WireGuard, "as WARP's own client", true},
	} {
		w, err := WARPOf(tc.c)
		if err != nil || w.Kind != tc.kind || w.Way.Hello.String() != tc.way || w.Own != tc.own || w.Way.Endpoint.Addr() != netip.MustParseAddr("192.0.2.1") {
			t.Errorf("%s: %+v (%s), %v", tc.c.Exit.Options, w, w.Way.Hello, err)
		}
	}
	through := warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408"}`)
	through.Via = []config.Stage{{Type: "relay"}}
	over := warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408"}`)
	over.Carrier.Type = "dns"
	for _, c := range []config.Chain{through, over, warpChain("relay", `{}`), warpChain(exit.WarpWGName, `{"endpoint":"a.example.test:2408"}`)} {
		if _, err := WARPOf(c); !errors.Is(err, ErrNotWARP) {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, c := range []config.Chain{
		warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408","private_key":"?"}`),
		warpChain(exit.WarpMASQUEName, `{"endpoint":"192.0.2.1:443","pins":["zz"]}`),
		warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443","fragment":{"size":[0,0]}}`),
	} {
		if _, err := WARPOf(c); err == nil || errors.Is(err, ErrNotWARP) {
			t.Errorf("%s: %v", c.Exit.Options, err)
		}
	}
}

// Over HTTP/2 the names come first, in their order, and pieces last; over UDP a
// call's first packets do; and what the chain says itself comes before all.
func TestHowAFlowMayBegin(t *testing.T) {
	names := []string{"a.example.test", "b.example.test"}
	of := func(c config.Chain) (out []string) {
		for _, h := range mustWARP(t, c).Hellos(names) {
			out = append(out, h.String())
		}
		for i, h := range out {
			if slices.Contains(out[:i], h) {
				t.Errorf("%s: %q twice", c.Exit.Type, h)
			}
		}
		return out
	}
	h2 := of(warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443"}`))
	if want := []string{"the name a.example.test", "the name b.example.test", "as WARP's own client", "no name", "in pieces of 8 to 64 bytes", "in tiny pieces"}; !slices.Equal(h2, want) {
		t.Errorf("over HTTP/2: %q", h2)
	}
	if own := of(warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443","no_sni":true}`)); own[0] != "no name" || own[1] != "the name a.example.test" || len(own) != len(h2) {
		t.Errorf("of a chain that says so itself: %q", own)
	}
	h3 := of(warpChain(exit.WarpMASQUEName, `{"endpoint":"192.0.2.1:443"}`))
	if h3[0] != "after a call's first packets (stun)" || !slices.Contains(h3, "as WARP's own client") || slices.ContainsFunc(h3, func(h string) bool { return strings.Contains(h, "example") }) {
		t.Errorf("over HTTP/3: %q", h3)
	}
	// Over WireGuard in its newer form with each of them, and in its own as a call
	// begins, right after the first.
	const newer = "in WireGuard's newer form"
	wg := of(warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408"}`))
	if want := []string{newer + ", after a call's first packets (stun)", "after a call's first packets (stun)", newer + ", after a quic packet and random bytes",
		newer + ", after a dns packet and random bytes", newer + ", after random bytes", newer}; !slices.Equal(wg, want) {
		t.Errorf("over WireGuard: %q", wg)
	}
	// What releases of before kept says nothing of a form: it was WireGuard's own.
	w := mustWARP(t, warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408"}`))
	way, err := w.Read(json.RawMessage(`{"endpoint":"192.0.2.7:500","noise":{"count":0,"first":"stun"}}`))
	if err != nil || !way.Same(w.Hellos(nil)[1]) {
		t.Errorf("%+v, %v", way, err)
	}
	if _, err := w.Read(json.RawMessage(`{"endpoint":"192.0.2.7:500","form":"another"}`)); err == nil {
		t.Error("a form there is none of was read")
	}
}

// A way is kept as the options it sets: read again it is the same, and so is that
// of the chain it is put into, of which nothing else changes.
func TestAWayIsWrittenAndRead(t *testing.T) {
	to := netip.MustParseAddrPort("[2001:db8::7]:8443")
	for _, c := range []config.Chain{
		warpChain(exit.WarpMASQUEName, `{"endpoint":"192.0.2.1:443","addresses":["198.51.100.2"],"noise":{"first":"dns","count":2}}`),
		warpChain(exit.WarpMASQUEH2Name, `{"endpoint":"192.0.2.1:443","addresses":["198.51.100.2"],"sni":"c.example.test"}`),
		warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:2408","addresses":["198.51.100.2"],"noise":{"first":"dns","count":2}}`),
	} {
		w := mustWARP(t, c)
		for _, hello := range w.Hellos([]string{"a.example.test"}) {
			way := Way{Endpoint: to, Hello: hello}
			again, err := w.Read(w.Write(way))
			if err != nil || again.Endpoint != to || !again.Same(hello) {
				t.Errorf("%s, %s: %+v (%s), %v", c.Exit.Type, hello, again, again.Hello, err)
			}
			out, err := w.With(c, way)
			if err != nil {
				t.Fatal(err)
			}
			if got := mustWARP(t, out).Way; got.Endpoint != to || !got.Same(hello) {
				t.Errorf("%s, %s: the chain is reached at %s, %s", c.Exit.Type, hello, got.Endpoint, got.Hello)
			}
			var o struct {
				Addresses []string `json:"addresses"`
			}
			if json.Unmarshal(out.Exit.Options, &o); !slices.Equal(o.Addresses, []string{"198.51.100.2"}) {
				t.Errorf("%s: its addresses became %v", c.Exit.Type, o.Addresses)
			}
		}
		if mustWARP(t, c).Way.Endpoint.Addr() != netip.MustParseAddr("192.0.2.1") {
			t.Error("the chain given was changed")
		}
	}
	if _, err := mustWARP(t, warpChain(exit.WarpWGName, `{"endpoint":"192.0.2.1:1"}`)).Read(json.RawMessage(`"mq 192.0.2.1:443"`)); err == nil {
		t.Error("what an earlier version kept was read")
	}
}

// A search returns those that answered, in the order they were asked in; those
// behind a key not known only where no other did.
func TestASearch(t *testing.T) {
	defer func(d time.Duration) { Settle = d }(Settle)
	Settle = 300 * time.Millisecond
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	known, other := testpeer.StartMASQUE(t, &key.PublicKey), testpeer.StartMASQUE(t, &key.PublicKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, tc := range []struct{ exit, known, other string }{
		{exit.WarpMASQUEName, known.Endpoint, other.Endpoint},
		{exit.WarpMASQUEH2Name, known.EndpointH2, other.EndpointH2},
	} {
		w := mustWARP(t, warpChain(tc.exit, `{"endpoint":"192.0.2.1:443","pins":["`+known.Pin+`"]}`))
		nobody := Way{Endpoint: netip.MustParseAddrPort("127.0.0.1:9")}
		good, unknown := Way{Endpoint: netip.MustParseAddrPort(tc.known)}, Way{Endpoint: netip.MustParseAddrPort(tc.other)}
		named := good
		named.Name = "a.example.test"
		got := w.Search(ctx, []Way{unknown, nobody, named, good}, 2*time.Second)
		if len(got) != 2 || got[0].Endpoint != good.Endpoint || got[0].Name != "a.example.test" || got[1].Name != "" || got[0].RTT <= 0 {
			t.Errorf("%s: %+v", tc.exit, got)
		}
		if got := w.Search(ctx, []Way{nobody, unknown}, time.Second); len(got) != 1 || got[0].Endpoint != unknown.Endpoint {
			t.Errorf("%s, only one behind a key not known: %+v", tc.exit, got)
		}
		if got := w.Search(ctx, []Way{nobody}, 300*time.Millisecond); len(got) != 0 {
			t.Errorf("%s, nobody: %+v", tc.exit, got)
		}
		if _, err := w.Probe(ctx, unknown, 2*time.Second); !errors.Is(err, masque.ErrUntrusted) {
			t.Errorf("%s: %v", tc.exit, err)
		}
	}
	if names := known.ServerNames(); !slices.Contains(names, "a.example.test") {
		t.Errorf("the names asked for: %q", names)
	}
}

// Over WireGuard an endpoint that takes the device's handshake answers, one after
// another for one device, and one that does not know it does not.
func TestASearchOverWireGuard(t *testing.T) {
	defer func(d time.Duration) { Settle = d }(Settle)
	Settle = 300 * time.Millisecond
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{1, 2, 3})
	options, _ := json.Marshal(map[string]any{
		"endpoint": peer.Endpoint, "private_key": base64.StdEncoding.EncodeToString(private),
		"peer_public_key": base64.StdEncoding.EncodeToString(peer.Public), "reserved": []int{1, 2, 3},
	})
	w := mustWARP(t, warpChain(exit.WarpWGName, string(options)))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ways := []Way{{Endpoint: netip.MustParseAddrPort("127.0.0.1:9")}, w.Way, {Endpoint: w.Way.Endpoint, Hello: Hello{Noise: warp.Noise{}}},
		{Endpoint: w.Way.Endpoint, Hello: Hello{Form: warp.FormTagged, Noise: warp.CallNoise}}}
	got := w.Search(ctx, ways, 2*time.Second)
	if len(got) != 3 || got[0].Noise.None() || !got[1].Noise.None() || got[2].Form != warp.FormTagged || peer.Tagged().Handshakes != 1 {
		t.Errorf("%+v", got)
	}
	_, stranger := testpeer.WireGuardKeys(t)
	peer.Admit(t, stranger)
	if got := w.Search(ctx, []Way{w.Way}, 500*time.Millisecond); len(got) != 0 {
		t.Errorf("of a device it does not know: %+v", got)
	}
}
