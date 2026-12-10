// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// looksLikeDNS reports whether a datagram begins as a DNS question does.
func looksLikeDNS(b []byte) bool {
	return len(b) > 12 && b[2]&0x80 == 0 && b[4] == 0 && b[5] == 1
}

// A WARP profile over WireGuard, against a peer that, as a censor might,
// lets a handshake by only when the flow began with what looks like DNS:
// the endpoint does not answer as the link has it, the engine finds that
// it does with other noise, connects, and remembers it for the network, so
// that the next time it connects at once.
func TestWireGuardIsFound(t *testing.T) {
	ctx := context.Background()
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	peer.RequireFirst(looksLikeDNS)

	options, _ := json.Marshal(map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(private),
		"peer_public_key": base64.StdEncoding.EncodeToString(peer.Public),
		"endpoint":        peer.Endpoint,
		"addresses":       []string{"10.9.0.2"},
	})
	p := config.Profile{Schema: config.SchemaVersion, ID: "warp", Name: "WARP", Chains: []config.Chain{{
		Exit: config.Stage{Type: exit.WarpWGName, Options: options}, Carrier: config.Stage{Type: carrier.DirectName},
	}}}
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exit.WarpWGSpec} {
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
	// Other endpoints are a silent one, not WARP's real ones.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	e.wireGuardCandidates = func() []netip.AddrPort { return []netip.AddrPort{silent.LocalAddr().(*net.UDPAddr).AddrPort()} }
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { e.Run(runCtx); close(done) }()
	defer func() { cancel(); <-done }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{"10.9.0.1:80"}
	connect := func() Status {
		t.Helper()
		if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for {
			s := e.Status()
			if s.State == StateConnected {
				return s
			}
			if s.State == StateFailed || time.Now().After(deadline) {
				t.Fatalf("the engine is %s: %s\n%s", s.State, s.Error, logged.String())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	began := time.Now()
	if s := connect(); s.Chain != "warp-wg > direct" {
		t.Fatalf("connected over %s", s.Chain)
	}
	t.Logf("connected in %v", time.Since(began).Round(time.Millisecond))
	text := logged.String()
	for _, said := range []string{"looking for one that does", `msg="found a WARP endpoint that answers the handshake" chain=0 endpoint=` + peer.Endpoint + ` noise="a dns packet and random bytes"`} {
		if !strings.Contains(text, said) {
			t.Errorf("the log does not say %q:\n%s", said, text)
		}
	}
	found := st.RecallFound("warp", "net-1", "wg "+p.Chains[0].Digest())
	if len(found) != 2 || found[0] != peer.Endpoint || !strings.Contains(found[1], `"first":"dns"`) {
		t.Errorf("remembered %q", found)
	}
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// The next time on this network the chain starts as it was found.
	began = time.Now()
	connect()
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("connecting again took %v", took)
	}
	if n := strings.Count(logged.String(), "looking for one that does"); n != 1 {
		t.Errorf("searched %d times", n)
	}
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// Where nothing answers, that is said, and the chain is not built:
	// no endpoint would give it a handshake. Asked to connect again, the
	// engine looks again.
	peer.RequireFirst(func([]byte) bool { return false })
	other := p
	other.ID = "warp-2"
	e.wireGuardSearchTimeout = 5 * time.Second
	const nothing = "no WARP endpoint answered the handshake: WireGuard"
	for attempt := 1; attempt <= 2; attempt++ {
		if err := e.Connect(ctx, other, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for strings.Count(logged.String(), nothing) < attempt || e.Status().State != StateFailed {
			if time.Now().After(deadline) {
				t.Fatalf("attempt %d: the engine is %s\n%s", attempt, e.Status().State, logged.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		if s := e.Status(); !strings.Contains(s.Error, "no WARP endpoint answers the WireGuard handshake") {
			t.Errorf("failed with %q", s.Error)
		}
		if err := e.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logged.String(), "looking for one that does"); n != 3 {
		t.Errorf("searched %d times in all:\n%s", n, logged.String())
	}

	// Round after round of one connection, it is not searched for again
	// for a while: given up at once, as soon as its endpoint does not
	// answer.
	if err := e.Connect(ctx, other, settings, ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(40 * time.Second)
	for !strings.Contains(logged.String(), "not looking again yet") {
		if time.Now().After(deadline) {
			t.Fatalf("the rounds after the first searched again:\n%s", logged.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logged.String(), "looking for one that does"); n != 4 {
		t.Errorf("searched %d times in all:\n%s", n, logged.String())
	}
}
