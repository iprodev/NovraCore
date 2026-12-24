// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/stunmsg"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// wireGuardOptionsFor returns the options of a client of peer.
func wireGuardOptionsFor(peer *testpeer.WireGuard, private []byte, reserved [3]byte) json.RawMessage {
	raw, _ := json.Marshal(map[string]any{
		"type":            WarpWGName,
		"private_key":     base64.StdEncoding.EncodeToString(private),
		"peer_public_key": base64.StdEncoding.EncodeToString(peer.Public),
		"endpoint":        peer.Endpoint,
		"addresses":       []string{"10.9.0.2"},
		"reserved":        []int{int(reserved[0]), int(reserved[1]), int(reserved[2])},
	})
	return raw
}

func TestWireGuardExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	private, public := testpeer.WireGuardKeys(t)
	reserved := [3]byte{1, 2, 3}
	peer := testpeer.StartWireGuard(t, public, reserved)

	st, err := WarpWGSpec.New(ctx, transport.Env{}, carrier.Direct{}, wireGuardOptionsFor(peer, private, reserved))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		t.Fatalf("Warm: %v", err)
	}

	// A stream through the tunnel.
	dst, _ := transport.ParseAddress("10.9.0.1:80")
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return st.(transport.StreamDialer).DialStream(ctx, dst)
		},
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://10.9.0.1/", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET through the tunnel: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != testpeer.Body {
		t.Errorf("body of %d bytes, %v", len(body), err)
	}

	// Datagrams through the tunnel.
	dst, _ = transport.ParseAddress("10.9.0.1:7")
	pc, err := st.(transport.PacketDialer).DialPacket(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	for _, msg := range []string{"ping", strings.Repeat("x", 1000)} {
		if _, err := pc.WriteTo([]byte(msg), nil); err != nil {
			t.Fatal(err)
		}
		n, _, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != strings.ToUpper(msg) {
			t.Errorf("echo of %d bytes: %d bytes, %v", len(msg), n, err)
		}
	}

	// Every message carried the reserved bytes the peer expects, and its
	// own were cleared before WireGuard saw them, or nothing above would
	// have worked.
	if n := peer.WrongReserved(); n != 0 {
		t.Errorf("%d messages reached the peer without the reserved bytes", n)
	}
}

// Noise goes before every handshake over the network itself, so that a
// censor that drops WireGuard's first message when it comes first does not
// see it first; {"count": 0} sends none, and then such a censor stops it.
func TestWireGuardNoise(t *testing.T) {
	private, public := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, public, [3]byte{})
	peer.DropBare(true)
	warm := func(options json.RawMessage) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		st, err := WarpWGSpec.New(ctx, transport.Env{}, carrier.Direct{}, options)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		return st.(transport.Warmer).Warm(ctx)
	}
	if err := warm(wireGuardOptionsFor(peer, private, [3]byte{})); err != nil {
		t.Fatalf("with the default noise: %v", err)
	}
	if datagrams, initiations := peer.Noise(); initiations != 1 || datagrams != 2 {
		t.Errorf("%d datagrams of noise before %d initiations, want a call's two", datagrams, initiations)
	}

	without := withOption(wireGuardOptionsFor(peer, private, [3]byte{}), "noise", map[string]any{"count": 0})
	if err := warm(without); err == nil || !strings.Contains(err.Error(), "no handshake") {
		t.Errorf("without noise, past a censor of handshakes: %v", err)
	}
	random := withOption(wireGuardOptionsFor(peer, private, [3]byte{}), "noise", map[string]any{"count": 5})
	before, again := peer.Noise()
	if err := warm(random); err != nil {
		t.Fatalf("with random noise: %v", err)
	}
	if datagrams, initiations := peer.Noise(); initiations == again || datagrams-before < 5*(initiations-again) {
		t.Errorf("%d datagrams of random noise before %d initiations", datagrams-before, initiations-again)
	}
	shaped := withOption(wireGuardOptionsFor(peer, private, [3]byte{}), "noise", map[string]any{"count": 2, "size": []int{100, 100}, "delay_ms": []int{0, 0}})
	before, _ = peer.Noise()
	if err := warm(shaped); err != nil {
		t.Fatalf("with noise of its own: %v", err)
	}
	if after, _ := peer.Noise(); after-before < 2 {
		t.Errorf("%d datagrams of noise", after-before)
	}
	// As a call: its two packets once on the path, whatever else is said, as
	// releases that sent random bytes after them did.
	peer.RequireFirst(func(b []byte) bool { return len(b) == 96 && stunmsg.Is(b) })
	before, _ = peer.Noise()
	if err := warm(withOption(wireGuardOptionsFor(peer, private, [3]byte{}), "noise", map[string]any{"first": "stun", "count": 5})); err != nil {
		t.Fatalf("beginning as a call: %v", err)
	}
	if after, _ := peer.Noise(); after-before != 2 {
		t.Errorf("%d datagrams before a call's", after-before)
	}
	peer.RequireFirst(nil)
	for _, bad := range []map[string]any{
		{"count": 33}, {"count": 2, "size": []int{10}}, {"count": 2, "size": []int{50, 10}},
		{"count": 2, "size": []int{10, 2000}}, {"count": 2, "delay_ms": []int{0, 900}},
	} {
		if _, err := WarpWGSpec.New(context.Background(), transport.Env{}, carrier.Direct{}, withOption(wireGuardOptionsFor(peer, private, [3]byte{}), "noise", bad)); err == nil {
			t.Errorf("noise %v was taken", bad)
		}
	}
}

// withOption returns options with one more field.
func withOption(options json.RawMessage, name string, value any) json.RawMessage {
	var fields map[string]any
	json.Unmarshal(options, &fields)
	fields[name] = value
	raw, _ := json.Marshal(fields)
	return raw
}

// Warm reports a tunnel that cannot work: here the peer does not know the
// client's key.
func TestWireGuardExitWithoutHandshake(t *testing.T) {
	private, _ := testpeer.WireGuardKeys(t)
	_, other := testpeer.WireGuardKeys(t)
	peer := testpeer.StartWireGuard(t, other, [3]byte{})
	st, err := WarpWGSpec.New(context.Background(), transport.Env{}, carrier.Direct{}, wireGuardOptionsFor(peer, private, [3]byte{}))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := st.(transport.Warmer).Warm(ctx); err == nil || !strings.Contains(err.Error(), "no handshake") {
		t.Errorf("Warm with a key the peer does not know: %v", err)
	}
}

func TestWireGuardOptions(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good := map[string]any{
		"private_key": key, "peer_public_key": key, "endpoint": "192.0.2.1:2408", "addresses": []string{"172.16.0.2"},
	}
	with := func(k string, v any) json.RawMessage {
		m := map[string]any{}
		for gk, gv := range good {
			m[gk] = gv
		}
		m[k] = v
		raw, _ := json.Marshal(m)
		return raw
	}
	ctx := context.Background()
	for name, raw := range map[string]json.RawMessage{
		"short key":               with("private_key", "AAAA"),
		"key not in base64":       with("peer_public_key", strings.Repeat("!", 44)),
		"endpoint without a port": with("endpoint", "192.0.2.1"),
		"no addresses":            with("addresses", []string{}),
		"address not an IP":       with("addresses", []string{"example.org"}),
		"two reserved bytes":      with("reserved", []int{1, 2}),
		"reserved over 255":       with("reserved", []int{1, 2, 300}),
		"small MTU":               with("mtu", 500),
		"unknown option":          with("obfuscation", true),
		"DNS not an IP":           with("dns", []string{"dns.example"}),
	} {
		if st, err := WarpWGSpec.New(ctx, transport.Env{}, carrier.Direct{}, raw); err == nil {
			st.Close()
			t.Errorf("accepted options with %s", name)
		}
	}
	// It needs datagrams below.
	if _, err := WarpWGSpec.New(ctx, transport.Env{}, &tunnelExit{name: "socks5"}, with("mtu", 1280)); err == nil {
		t.Error("built over a stage without datagrams")
	}
}
