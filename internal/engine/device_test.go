// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/provision"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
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
	var kinds []string
	for i, c := range p.Chains {
		kinds = append(kinds, c.Exit.Type)
		var o map[string]any
		json.Unmarshal(c.Exit.Options, &o)
		switch c.Exit.Type {
		case exit.WarpMASQUEName:
			o["endpoint"] = silent.LocalAddr().String()
		case exit.WarpMASQUEH2Name:
			o["endpoint"] = mute.Addr().String()
		default:
			continue
		}
		p.Chains[i].Exit.Options, _ = json.Marshal(o)
	}
	if want := []string{exit.WarpMASQUEName, exit.WarpMASQUEH2Name, exit.WarpWGName}; !slices.Equal(kinds, want) {
		t.Fatalf("the chains are %v", kinds)
	}

	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exit.WarpWGSpec, exit.WarpMASQUESpec, exit.WarpMASQUEH2Spec} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logged lockedBuffer
	e := New(Config{
		Registry: reg, Memory: st, Network: func() string { return "net-1" },
		Logger: slog.New(slog.NewTextHandler(&logged, nil)),
	})
	e.masqueCandidates = func(bool) []netip.AddrPort { return nil }
	e.wireGuardCandidates = func() []netip.AddrPort { return nil }
	e.masqueSearchTimeout = 3 * time.Second
	e.wireGuardSearchTimeout = 3 * time.Second
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { e.Run(runCtx); close(done) }()
	defer func() { cancel(); <-done }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{"10.9.0.1:80"}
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
		`msg="looking at the same time for a way for the chain over MASQUE that comes later" chain=1 over=HTTP/2`,
		`msg="the device was on MASQUE and was brought back to WireGuard"`,
		`msg="the device was put back on MASQUE"`,
		`msg="no way to WARP over MASQUE was found here a short while ago: not looking again yet" chain=0`,
		`msg="no WARP endpoint answered the handshake here a short while ago: not looking again yet" chain=2`,
	} {
		if !strings.Contains(text, said) {
			t.Errorf("the log does not say %s:\n%s", said, text)
		}
	}
	if n := strings.Count(text, "looking for a way that does"); n != 1 {
		t.Errorf("searched for MASQUE over HTTP/3 %d times:\n%s", n, text)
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
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exit.WarpWGSpec, exit.WarpMASQUESpec, exit.WarpMASQUEH2Spec} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logged lockedBuffer
	e := New(Config{
		Registry: reg, Memory: st, Network: func() string { return "net-1" },
		Logger: slog.New(slog.NewTextHandler(&logged, nil)),
	})
	e.masqueCandidates = func(bool) []netip.AddrPort { return nil }
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { e.Run(runCtx); close(done) }()
	defer func() { cancel(); <-done }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{"10.9.0.1:80"}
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
