// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

func masqueKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, base64.StdEncoding.EncodeToString(der)
}

// masqueOptionsFor returns the options of a client of peer, with further
// options on top. The resolver is the one the stand-in has inside.
func masqueOptionsFor(peer *testpeer.MASQUE, key string, extra map[string]any) json.RawMessage {
	opts := map[string]any{
		"private_key": key, "endpoint": peer.Endpoint, "addresses": []string{"10.9.0.2"},
		"pins": []string{peer.Pin}, "dns": []string{"10.9.0.1"},
	}
	for k, v := range extra {
		opts[k] = v
	}
	raw, _ := json.Marshal(opts)
	return raw
}

// insideClient returns an HTTP client whose connections go through st.
func insideClient(st transport.Stage) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dst, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			return st.(transport.StreamDialer).DialStream(ctx, dst)
		},
	}}
}

// fetchInside gets the page the far end serves, through st.
func fetchInside(t *testing.T, ctx context.Context, st transport.Stage) {
	t.Helper()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://10.9.0.1/", nil)
	resp, err := insideClient(st).Do(req)
	if err != nil {
		t.Fatalf("GET through the tunnel: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != testpeer.Body {
		t.Fatalf("body of %d bytes, %v", len(body), err)
	}
}

// uploadInside sends the far end more than a few packets' worth, which
// travels in packets as large as the tunnel carries, and checks that all
// of it arrived.
func uploadInside(t *testing.T, ctx context.Context, st transport.Stage) {
	t.Helper()
	sent := make([]byte, 300<<10)
	rand.Read(sent)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://10.9.0.1/", bytes.NewReader(sent))
	resp, err := insideClient(st).Do(req)
	if err != nil {
		t.Fatalf("POST through the tunnel: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	sum := sha256.Sum256(sent)
	if err != nil || string(got) != hex.EncodeToString(sum[:]) {
		t.Fatalf("the far end got something else than was sent: %q, %v", got, err)
	}
}

// lockedBuffer collects a log that is written while it is read.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestMASQUEExit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	logged := &lockedBuffer{}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("%d tunnels; the stage's log:\n%s", peer.Tunnels(), logged.String())
		}
	})
	env := transport.Env{Logger: slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug}))}
	st, err := WarpMASQUESpec.New(ctx, env, carrier.Direct{}, masqueOptionsFor(peer, encoded, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		t.Fatalf("warming a tunnel that works: %v", err)
	}

	// Streams through the tunnel, both ways, and datagrams.
	fetchInside(t, ctx, st)
	uploadInside(t, ctx, st)
	dst, _ := transport.ParseAddress("10.9.0.1:7")
	pc, err := st.(transport.PacketDialer).DialPacket(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 2048)
	for _, msg := range []string{"ping", strings.Repeat("x", 1200)} {
		if _, err := pc.WriteTo([]byte(msg), nil); err != nil {
			t.Fatal(err)
		}
		n, _, err := pc.ReadFrom(buf)
		if err != nil || string(buf[:n]) != strings.ToUpper(msg) {
			t.Errorf("echo of %d bytes: %d bytes, %v", len(msg), n, err)
		}
	}

	// The request was what such an endpoint expects, under the name
	// WARP's client sends.
	if wrong := peer.Wrong(); len(wrong) != 0 {
		t.Errorf("the endpoint objected: %v", wrong)
	}
	if names := peer.ServerNames(); len(names) != 1 || names[0] != masque.ServerName {
		t.Errorf("server names %v", names)
	}
	// What the endpoint runs and assigns is there for whoever looks.
	for _, want := range []string{`msg="endpoint settings"`, "0x33=1", `msg="the endpoint assigned addresses"`, "assigned=[10.9.0.2/32]"} {
		if !strings.Contains(logged.String(), want) {
			t.Errorf("the log lacks %s:\n%s", want, logged.String())
		}
	}

	// The endpoint drops the connection; the tunnel comes back on its own.
	peer.DropConnections()
	deadline := time.Now().Add(15 * time.Second)
	for peer.Tunnels() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("the tunnel was not opened again:\n%s", logged.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	fetchInside(t, ctx, st)
	uploadInside(t, ctx, st)
}

func TestMASQUEExitWarm(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for a probe to give up")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	// An endpoint that accepts the tunnel and carries nothing through it
	// is found out, and the error says what happened.
	peer.Silence(true)
	st, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	start := time.Now()
	err = st.(transport.Warmer).Warm(ctx)
	if err == nil || !strings.Contains(err.Error(), "nothing came back") || !strings.Contains(err.Error(), "10.9.0.1") {
		t.Errorf("warming a tunnel that carries nothing: %v", err)
	}
	if d := time.Since(start); d < masqueProbeTimeout-time.Second || d > masqueProbeTimeout+5*time.Second {
		t.Errorf("gave up after %s", d)
	}
	// Once packets pass, the same tunnel warms.
	peer.Silence(false)
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		t.Errorf("warming once packets pass: %v", err)
	}

	// A device with no address a resolver can be reached from is not
	// probed.
	st6, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"addresses": []string{"fd00::2"}}))
	if err != nil {
		t.Fatal(err)
	}
	defer st6.Close()
	if err := st6.(transport.Warmer).Warm(ctx); err != nil {
		t.Errorf("warming without a resolver to ask: %v", err)
	}
}

func TestMASQUEExitRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	// Without its key among the pins the stand-in is not WARP: the
	// built-in pins are Cloudflare's. The handshake fails, the error
	// names the key presented, and nothing is asked of the endpoint.
	for name, pins := range map[string]any{"no pins": nil, "another pin": []string{strings.Repeat("ab", 32)}} {
		st, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"pins": pins}))
		if err == nil {
			st.Close()
			t.Errorf("%s: connected to an endpoint whose key is not pinned", name)
		} else if !errors.Is(err, masque.ErrUntrusted) || !strings.Contains(err.Error(), peer.Pin) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := peer.Tunnels(); n != 0 || len(peer.Wrong()) != 0 {
		t.Errorf("after refused handshakes: %d tunnels, objections %v", n, peer.Wrong())
	}

	// A device the endpoint does not know is told so, once: a verdict is
	// not tried again.
	_, stranger := masqueKey(t)
	st, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, stranger, nil))
	var status masque.StatusError
	if err == nil {
		st.Close()
		t.Error("a device the endpoint does not know got a tunnel")
	} else if !errors.As(err, &status) || status != 403 {
		t.Errorf("error for an unknown device: %v", err)
	}
	if wrong := peer.Wrong(); len(wrong) != 1 {
		t.Errorf("the endpoint was asked %d times", len(wrong))
	}

	// Another server name, for networks that block the usual one.
	st, err = WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, map[string]any{"sni": "www.example.org"}))
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if names := peer.ServerNames(); names[len(names)-1] != "www.example.org" {
		t.Errorf("server names %v", names)
	}
}

func TestMASQUEExitTriesAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key, encoded := masqueKey(t)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)

	// An endpoint that closes the first attempts for no reason, the way
	// WARP's have been seen to, gets another.
	peer.CutShort(masqueAttempts - 1)
	st, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, nil))
	if err != nil {
		t.Fatalf("after %d attempts cut short: %v", masqueAttempts-1, err)
	}
	fetchInside(t, ctx, st)
	st.Close()

	// One that keeps doing it is given up on.
	peer.CutShort(masqueAttempts)
	if st, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, masqueOptionsFor(peer, encoded, nil)); err == nil {
		st.Close()
		t.Errorf("a tunnel after %d attempts cut short", masqueAttempts)
	} else if !masque.Transient(err) {
		t.Errorf("gave up with %v", err)
	}
}

func TestMASQUEOptions(t *testing.T) {
	_, key := masqueKey(t)
	good := map[string]any{"private_key": key, "endpoint": "192.0.2.1:443", "addresses": []string{"172.16.0.2"}}
	with := func(k string, v any) json.RawMessage {
		m := map[string]any{}
		for gk, gv := range good {
			m[gk] = gv
		}
		m[k] = v
		raw, _ := json.Marshal(m)
		return raw
	}
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384, _ := x509.MarshalPKCS8PrivateKey(other)
	wireGuardKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	ctx := context.Background()
	for name, raw := range map[string]json.RawMessage{
		"a WireGuard key":         with("private_key", wireGuardKey),
		"a key on another curve":  with("private_key", base64.StdEncoding.EncodeToString(p384)),
		"a key not in base64":     with("private_key", "!!!"),
		"endpoint without a port": with("endpoint", "192.0.2.1"),
		"no addresses":            with("addresses", []string{}),
		"an address with a mask":  with("addresses", []string{"172.16.0.2/32"}),
		"a resolver by name":      with("dns", []string{"one.one.one.one"}),
		"a short pin":             with("pins", []string{"abcd"}),
		"a pin not in hex":        with("pins", []string{strings.Repeat("zz", 32)}),
		"an MTU":                  with("mtu", 1280),
		"unknown option":          with("reserved", []int{1, 2, 3}),
	} {
		st, err := WarpMASQUESpec.New(ctx, transport.Env{}, carrier.Direct{}, raw)
		if err == nil {
			st.Close()
			t.Errorf("accepted options with %s", name)
		} else if !errors.Is(err, transport.ErrBadOptions) {
			t.Errorf("options with %s: %v", name, err)
		}
	}
	if _, err := WarpMASQUESpec.New(ctx, transport.Env{}, &tunnelExit{name: "socks5"}, with("sni", "x")); err == nil {
		t.Error("built over a stage without datagrams")
	}
}
