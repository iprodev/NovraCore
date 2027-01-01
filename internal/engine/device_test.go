// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/provision"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/warp"
	"github.com/iprodev/novracore/internal/warp/places"
)

// A WARP profile with MASQUE first where nothing answers, over MASQUE or
// WireGuard: the chain over HTTP/2 is searched for at the same time as the
// one over HTTP/3, ahead of its turn; the device, moved to WireGuard for
// its search, is put back on MASQUE when that search finds nothing too, so
// that MASQUE need not ask the API for it later; and in the rounds that
// follow nothing is searched for, the API is not asked, and each chain is
// given up as soon as its endpoint does not answer.
func TestTheDeviceIsPutBackOnMASQUE(t *testing.T) {
	ctx := context.Background()
	api := testpeer.StartWARP(t)
	p, err := provision.WARP(ctx, provision.WARPOptions{Client: &warp.Client{BaseURL: api.API}, MASQUEFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	if api.Tunnel() != "masque" {
		t.Fatalf("the device is on %q", api.Tunnel())
	}
	// Nothing answers: WireGuard's endpoint drops every flow, and the
	// MASQUE endpoints are a socket that never answers and a listener
	// that reads and says nothing.
	api.WireGuard.RequireFirst(func([]byte) bool { return false })
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	go func() {
		for {
			c, err := mute.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	lists := places.Lists{
		HTTP3: at(silent.LocalAddr().(*net.UDPAddr).AddrPort()), HTTP2: at(netip.MustParseAddrPort(mute.Addr().String())),
		WireGuard: at(netip.MustParseAddrPort(api.WireGuard.Endpoint)),
	}
	var kinds []string
	for i, c := range p.Chains {
		kinds = append(kinds, c.Exit.Type)
		var o map[string]any
		json.Unmarshal(c.Exit.Options, &o)
		switch c.Exit.Type {
		case exit.WarpMASQUEName:
			o["endpoint"] = lists.HTTP3.Addresses[0]
		case exit.WarpMASQUEH2Name:
			o["endpoint"] = lists.HTTP2.Addresses[0]
		default:
			continue
		}
		p.Chains[i].Exit.Options, _ = json.Marshal(o)
	}
	if want := []string{exit.WarpMASQUEName, exit.WarpMASQUEH2Name, exit.WarpWGName}; !slices.Equal(kinds, want) {
		t.Fatalf("the chains are %v", kinds)
	}

	bench := newWARPBench(t, lists)
	e, settings, logged := bench.e, bench.settings, bench.logged
	began := time.Now()
	if err := e.Connect(ctx, p, settings, ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	// The second round, which searches for nothing.
	deadline := time.Now().Add(90 * time.Second)
	for strings.Count(logged.String(), `msg="trying again"`) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("no second round:\n%s", logged.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	text := logged.String()
	t.Logf("two rounds in %v", time.Since(began).Round(time.Millisecond))
	for _, said := range []string{
		`msg="looking at the same time for a way for the chain that comes later" chain=1 over="MASQUE over HTTP/2"`,
		`msg="the device was on MASQUE and was brought back to WireGuard"`,
		`msg="the device was put back on MASQUE"`,
		`msg="no way to WARP that carries was found here a short while ago: not looking again yet" chain=0`,
		`msg="no way to WARP that carries was found here a short while ago: not looking again yet" chain=1`,
		`msg="no way to WARP that carries was found here a short while ago: not looking again yet" chain=2`,
	} {
		if !strings.Contains(text, said) {
			t.Errorf("the log does not say %s:\n%s", said, text)
		}
	}
	if n := strings.Count(text, "looking for another way"); n != 2 {
		t.Errorf("searched, but for the chain ahead of its turn, %d times:\n%s", n, text)
	}
	if n := strings.Count(text, "looking at the same time"); n != 1 {
		t.Errorf("searched ahead %d times:\n%s", n, text)
	}
	if api.Tunnel() != "masque" {
		t.Errorf("the device was left on %q", api.Tunnel())
	}
	asked := api.Requests()
	moves := slices.DeleteFunc(slices.Clone(asked), func(r string) bool { return r != "wireguard" && r != "masque" })
	// Made with MASQUE first: moved to MASQUE once; then to WireGuard and
	// back, once in all.
	if !slices.Equal(moves[len(moves)-2:], []string{"wireguard", "masque"}) || strings.Count(strings.Join(asked, " "), "wireguard") != 1 {
		t.Errorf("the API was asked %v", asked)
	}
}

// A profile with MASQUE first, over which nothing answers: the chain over WireGuard finds its
// device on MASQUE, where no handshake is answered. Once it was brought back, what was tried
// before that is tried again, as it began with what is best: the tunnel goes in WireGuard's newer
// form, then and the next time.
func TestADeviceBroughtBackGoesInTheNewerForm(t *testing.T) {
	ctx := context.Background()
	api := testpeer.StartWARP(t)
	p, err := provision.WARP(ctx, provision.WARPOptions{Client: &warp.Client{BaseURL: api.API}, MASQUEFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	p.Chains = slices.DeleteFunc(p.Chains, func(c config.Chain) bool { return c.Exit.Type == exit.WarpMASQUEH2Name })
	lists := places.Lists{HTTP3: at(silent.LocalAddr().(*net.UDPAddr).AddrPort()), WireGuard: at(netip.MustParseAddrPort(api.WireGuard.Endpoint))}
	var o map[string]any
	json.Unmarshal(p.Chains[0].Exit.Options, &o)
	o["endpoint"] = lists.HTTP3.Addresses[0]
	p.Chains[0].Exit.Options, _ = json.Marshal(o)
	b := newWARPBench(t, lists)
	from := 0
	for _, time_ := range []string{"the first time", "the second"} {
		s, took := b.connect(t, p)
		text := b.logged.String()[from:]
		if s.State != StateConnected || strings.Count(text, `msg="WARP is reached"`) != 1 || !strings.Contains(text, `msg="WARP is reached" chain=1 over=WireGuard endpoint=`+api.WireGuard.Endpoint+` form=newer how="after a call's`) {
			t.Fatalf("%s: %s after %v: %s\n%s", time_, s.State, took, s.Error, text)
		}
		t.Logf("%s: connected in %v", time_, took.Round(time.Millisecond))
		if brought := strings.Contains(text, "was brought back to WireGuard"); brought != (time_ == "the first time") {
			t.Errorf("%s: the device was brought back: %v", time_, brought)
		}
		b.disconnect(t)
		from = len(b.logged.String())
	}
}

// An endpoint that presents a key the profile does not know, as WARP's
// endpoints come to present new ones: the exit asks the API which key the
// endpoints present, changing nothing, takes it as the API names it, and
// connects without moving the device; the engine keeps the key for the
// profile, and the next connection needs no API at all.
func TestAKeyTheAPINamesIsKept(t *testing.T) {
	ctx := context.Background()
	api := testpeer.StartWARP(t)
	p, err := provision.WARP(ctx, provision.WARPOptions{Client: &warp.Client{BaseURL: api.API}, MASQUEFirst: true})
	if err != nil {
		t.Fatal(err)
	}
	// The link knows no key of the endpoint's.
	for i, c := range p.Chains {
		if c.Exit.Type != exit.WarpMASQUEName && c.Exit.Type != exit.WarpMASQUEH2Name {
			continue
		}
		var o map[string]any
		json.Unmarshal(c.Exit.Options, &o)
		delete(o, "pins")
		p.Chains[i].Exit.Options, _ = json.Marshal(o)
	}
	bench := newWARPBench(t, places.Lists{
		HTTP3: at(netip.MustParseAddrPort(api.MASQUE.Endpoint)), HTTP2: at(netip.MustParseAddrPort(api.MASQUE.EndpointH2)),
		WireGuard: at(netip.MustParseAddrPort(api.WireGuard.Endpoint)),
	})
	e, st, settings, logged := bench.e, bench.st, bench.settings, bench.logged
	before := len(api.Requests())
	for attempt := 1; attempt <= 2; attempt++ {
		if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(40 * time.Second)
		for e.Status().State != StateConnected {
			if s := e.Status(); s.State == StateFailed || time.Now().After(deadline) {
				t.Fatalf("attempt %d: the engine is %s: %s\n%s", attempt, s.State, s.Error, logged.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if chain := e.Status().Chain; chain != "warp-masque > direct" {
			t.Errorf("attempt %d: connected over %s", attempt, chain)
		}
		if err := e.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
		if attempt == 1 {
			// Asked once, without moving the device.
			if asked := api.Requests()[before:]; !slices.Equal(asked, []string{"get"}) {
				t.Errorf("the API was asked %v", asked)
			}
			before = len(api.Requests())
		}
	}
	if asked := api.Requests()[before:]; len(asked) != 0 {
		t.Errorf("the second connection asked the API %v", asked)
	}
	if kept := st.RecallPins(p.ID); !slices.Equal(kept, []string{api.MASQUE.Pin}) {
		t.Errorf("kept %v, not the endpoint's key %s", kept, api.MASQUE.Pin)
	}
	text := logged.String()
	for _, said := range []string{
		`msg="the endpoint presents a key not known before, which the API names as WARP's: trying again with it"`,
		`msg="kept the key WARP's MASQUE endpoints present, as the API named it: the API need not be asked for it again"`,
	} {
		if strings.Count(text, said) != 1 {
			t.Errorf("the log does not say once %s:\n%s", said, text)
		}
	}
}
