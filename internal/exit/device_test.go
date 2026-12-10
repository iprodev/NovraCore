// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/warp"
)

// oneDevice registers a device with the stand-in and returns the options
// of the two exits for it, the way a link for both holds them, with the
// device left on WireGuard.
func oneDevice(t *testing.T, ctx context.Context, w *testpeer.WARP) (wireGuard, viaMASQUE map[string]any) {
	t.Helper()
	api := &warp.Client{BaseURL: w.API}
	d, err := api.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m, err := api.EnrollMASQUE(ctx, d.ID, d.Token, key)
	if err != nil {
		t.Fatal(err)
	}
	own, err := ecdh.X25519().NewPrivateKey(d.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.EnrollWireGuard(ctx, d.ID, d.Token, own.PublicKey().Bytes()); err != nil {
		t.Fatal(err)
	}
	device := map[string]any{"id": d.ID, "token": d.Token, "api": w.API}
	wireGuard = map[string]any{
		"private_key":     base64.StdEncoding.EncodeToString(d.PrivateKey),
		"peer_public_key": base64.StdEncoding.EncodeToString(d.PeerPublicKey),
		"endpoint":        d.Endpoint.String(),
		"addresses":       []string{d.Addresses[0].String()},
		"reserved":        []int{int(d.Reserved[0]), int(d.Reserved[1]), int(d.Reserved[2])},
		"device":          device,
	}
	viaMASQUE = map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(m.PrivateKey),
		"endpoint":    m.Endpoint.String(),
		"addresses":   []string{m.Addresses[0].String()},
		"pins":        []string{hex.EncodeToString(m.EndpointPin)},
		"device":      device,
	}
	return wireGuard, viaMASQUE
}

// through builds an exit from options, warms it, and fetches a page
// through it.
func through(t *testing.T, ctx context.Context, spec transport.Spec, options map[string]any) error {
	t.Helper()
	raw, _ := json.Marshal(options)
	st, err := spec.New(ctx, transport.Env{}, carrier.Direct{}, raw)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.(transport.Warmer).Warm(ctx); err != nil {
		return err
	}
	fetchInside(t, ctx, st)
	return nil
}

// without returns options without one of them.
func without(options map[string]any, name string) map[string]any {
	out := map[string]any{}
	for k, v := range options {
		if k != name {
			out[k] = v
		}
	}
	return out
}

func TestOneDeviceBothExits(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	w := testpeer.StartWARP(t)
	wg, mq := oneDevice(t, ctx, w)
	asked := func() string { return strings.Join(w.Requests()[4:], " ") } // after the registration

	// The device is on WireGuard: that exit works, and asks the API
	// nothing.
	if err := through(t, ctx, WarpWGSpec, wg); err != nil {
		t.Fatalf("WireGuard with the device on WireGuard: %v", err)
	}
	if got := asked(); got != "" {
		t.Errorf("the API was asked: %s", got)
	}

	// MASQUE with the device on WireGuard: without the device's name the
	// exit can only report that the endpoint does not know it.
	var status masque.StatusError
	if err := through(t, ctx, WarpMASQUESpec, without(mq, "device")); !errors.As(err, &status) {
		t.Errorf("MASQUE with the device on WireGuard, and no way to move it: %v", err)
	}
	// With it, the exit has the API enrol its key and gets its tunnel.
	if err := through(t, ctx, WarpMASQUESpec, mq); err != nil {
		t.Fatalf("MASQUE with the device on WireGuard: %v", err)
	}
	if got := asked(); got != "masque" || w.Tunnel() != "masque" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}
	// From then on MASQUE works without the API.
	if err := through(t, ctx, WarpMASQUESpec, mq); err != nil {
		t.Fatalf("MASQUE with the device on MASQUE: %v", err)
	}
	if got := asked(); got != "masque" {
		t.Errorf("the API was asked: %s", got)
	}

	// WireGuard with the device on MASQUE: no handshake comes, and
	// without the device's name that is all there is to say.
	short, stop := context.WithTimeout(ctx, 2*time.Second)
	err := through(t, short, WarpWGSpec, without(wg, "device"))
	stop()
	if err == nil || !strings.Contains(err.Error(), "no handshake") {
		t.Errorf("WireGuard with the device on MASQUE, and no way to move it: %v", err)
	}
	// With it, the exit asks which tunnel the device is on, has the
	// WireGuard key enrolled again, and the handshake comes.
	if err := through(t, ctx, WarpWGSpec, wg); err != nil {
		t.Fatalf("WireGuard with the device on MASQUE: %v", err)
	}
	if got := asked(); got != "masque get wireguard" || w.Tunnel() != "wireguard" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}

	// The API out of reach when the device has to be moved: each exit
	// says what it found and what it could not do about it.
	w.Down(true)
	err = through(t, ctx, WarpMASQUESpec, mq)
	if !errors.As(err, &status) || !strings.Contains(err.Error(), "moving the device to MASQUE failed") {
		t.Errorf("MASQUE with the device on WireGuard and the API down: %v", err)
	}
	if err := through(t, ctx, WarpWGSpec, wg); err != nil {
		t.Errorf("WireGuard with the device on WireGuard and the API down: %v", err)
	}
	w.Down(false)
	if err := through(t, ctx, WarpMASQUESpec, mq); err != nil {
		t.Fatal(err)
	}
	w.Down(true)
	// A handshake that does not come, with an API that does not say why:
	// the wait is the same as without the device's name.
	short, stop = context.WithTimeout(ctx, wireGuardFirstWait+2*time.Second)
	err = through(t, short, WarpWGSpec, wg)
	stop()
	if err == nil || !strings.Contains(err.Error(), "no handshake") {
		t.Errorf("WireGuard with the device on MASQUE and the API down: %v", err)
	}
	w.Down(false)

	// A link with the key of the endpoints of another day: the API is
	// asked which key the endpoints present, which changes nothing, and
	// names today's; the device, on MASQUE already, is not moved.
	stale := without(mq, "pins")
	stale["pins"] = []string{strings.Repeat("00", 32)}
	if err := through(t, ctx, WarpMASQUESpec, without(stale, "device")); !errors.Is(err, masque.ErrUntrusted) {
		t.Errorf("MASQUE with an old pin, and no way to ask for the new one: %v", err)
	}
	before := len(w.Requests())
	if err := through(t, ctx, WarpMASQUESpec, stale); err != nil {
		t.Errorf("MASQUE with an old pin: %v", err)
	}
	if got := strings.Join(w.Requests()[before:], " "); got != "get" {
		t.Errorf("the API was asked %q", got)
	}

	// An API that takes a MASQUE key once and calls it invalid the next
	// time, as Cloudflare's is known to do at times: the exit has a new
	// key enrolled, and uses that.
	w.KeysOnce(true)
	if err := through(t, ctx, WarpWGSpec, wg); err != nil {
		t.Fatal(err)
	}
	before = len(w.Requests())
	if err := through(t, ctx, WarpMASQUESpec, mq); err != nil {
		t.Errorf("MASQUE with a key the API does not take again: %v", err)
	}
	if got := strings.Join(w.Requests()[before:], " "); got != "masque masque" || w.Tunnel() != "masque" {
		t.Errorf("the API was asked %q and the device is on %s", got, w.Tunnel())
	}
}

func TestDeviceOptions(t *testing.T) {
	ctx := context.Background()
	_, key := masqueKey(t)
	for name, device := range map[string]any{
		"no token":         map[string]any{"id": "device-1"},
		"no id":            map[string]any{"token": "token-1"},
		"an unknown field": map[string]any{"id": "device-1", "token": "token-1", "licence": "x"},
		"not an object":    "device-1",
		// The API is asked over TLS, or on this machine.
		"an API without TLS":     map[string]any{"id": "device-1", "token": "token-1", "api": "http://192.168.1.1"},
		"an API by name, no TLS": map[string]any{"id": "device-1", "token": "token-1", "api": "http://localhost:8080"},
		"an API that is a file":  map[string]any{"id": "device-1", "token": "token-1", "api": "file:///etc/passwd"},
		"an API with a password": map[string]any{"id": "device-1", "token": "token-1", "api": "https://user:pw@api.example"},
		"an API that is no URL":  map[string]any{"id": "device-1", "token": "token-1", "api": "api.cloudflareclient.com"},
	} {
		raw, _ := json.Marshal(map[string]any{
			"private_key": key, "endpoint": "192.0.2.1:443", "addresses": []string{"172.16.0.2"}, "device": device,
		})
		for _, spec := range []transport.Spec{WarpMASQUESpec, WarpMASQUEH2Spec} {
			st, err := spec.New(ctx, transport.Env{}, carrier.Direct{}, raw)
			if err == nil {
				st.Close()
				t.Errorf("%s accepted a device with %s", spec.Name, name)
			} else if !errors.Is(err, transport.ErrBadOptions) {
				t.Errorf("%s: a device with %s: %v", spec.Name, name, err)
			}
		}
	}
	for _, api := range []string{"", "https://api.devices.cloudflare.com", "http://127.0.0.1:8080", "http://[::1]:8080"} {
		if !PlausibleAPI(api) {
			t.Errorf("the API address %q was refused", api)
		}
	}
}

// What a WARP exit holds: its device, whichever tunnel it is for, and its
// key; so the exits of one device are never up together, nor two that
// share a key, and exits of other devices may be. A key is named by a
// digest of it, not by the key.
func TestWARPExitsHoldTheirDeviceAndKey(t *testing.T) {
	_, masqueKey := masqueKey(t)
	wireGuardKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	holds := func(spec transport.Spec, key string, device any) []string {
		t.Helper()
		options := map[string]any{"type": spec.Name, "private_key": key, "endpoint": "192.0.2.1:443"}
		if device != nil {
			options["device"] = device
		}
		raw, _ := json.Marshal(options)
		names := spec.Holds(raw)
		for _, name := range names {
			if strings.Contains(name, key) || strings.Contains(name, "token") {
				t.Errorf("%s names what it holds by a secret: %s", spec.Name, name)
			}
		}
		return names
	}
	device := map[string]any{"id": "device-1", "token": "token-1"}
	wg := holds(WarpWGSpec, wireGuardKey, device)
	h3 := holds(WarpMASQUESpec, masqueKey, device)
	h2 := holds(WarpMASQUEH2Spec, masqueKey, device)
	if len(wg) != 2 || len(h3) != 2 || wg[0] != "warp device device-1" || h3[0] != wg[0] || h2[0] != wg[0] {
		t.Errorf("the exits of one device hold %q, %q, %q", wg, h3, h2)
	}
	if wg[1] == h3[1] || h3[1] != h2[1] {
		t.Errorf("the keys are held as %q, %q, %q", wg[1], h3[1], h2[1])
	}
	// Without the device, the key alone; another device, another name.
	if got := holds(WarpWGSpec, wireGuardKey, nil); len(got) != 1 || got[0] != wg[1] {
		t.Errorf("an exit without its device holds %q", got)
	}
	if got := holds(WarpMASQUESpec, masqueKey, map[string]any{"id": "device-2", "token": "t"}); got[0] != "warp device device-2" {
		t.Errorf("another device is held as %q", got)
	}
	// Options that cannot be read hold nothing; building says why.
	if got := WarpWGSpec.Holds(json.RawMessage(`{"private_key": 1}`)); len(got) != 0 {
		t.Errorf("options that cannot be read hold %q", got)
	}
	if got := WarpWGSpec.Holds(json.RawMessage(`{}`)); len(got) != 0 {
		t.Errorf("no key holds %q", got)
	}
	for _, spec := range []transport.Spec{RelaySpec, SOCKS5Spec} {
		if spec.Holds != nil {
			t.Errorf("the %s exit holds something", spec.Name)
		}
	}
}

// The API is asked while the handshake is waited for, and neither wait
// cuts the other short.
func TestWireGuardWaitsForTheAPIAndTheHandshake(t *testing.T) {
	// warmed builds the WireGuard exit of a device, with a shorter wait
	// than a person is given, and warms it.
	warmed := func(t *testing.T, ctx context.Context, options map[string]any) (time.Duration, error) {
		raw, _ := json.Marshal(options)
		st, err := WarpWGSpec.New(ctx, transport.Env{}, carrier.Direct{}, raw)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		w := st.(*wireGuard)
		w.firstWait, w.wait, w.device.patience = 200*time.Millisecond, 6*time.Second, 8*time.Second
		start := time.Now()
		err = w.Warm(ctx)
		if err == nil {
			fetchInside(t, ctx, st)
		}
		return time.Since(start), err
	}

	// A slow API, as through a slow tunnel: its answer comes when the
	// wait for the handshake has run out, and still counts.
	t.Run("a slow API", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		w := testpeer.StartWARP(t)
		wg, mq := oneDevice(t, ctx, w)
		if err := through(t, ctx, WarpMASQUESpec, mq); err != nil {
			t.Fatal(err)
		}
		w.Delay(3500 * time.Millisecond) // two requests: seven seconds
		took, err := warmed(t, ctx, wg)
		if err != nil || w.Tunnel() != "wireguard" {
			t.Fatalf("after %v: %v, with the device on %s", took, err, w.Tunnel())
		}
		if took < 7*time.Second {
			t.Errorf("took %v, less than the API did", took)
		}
	})

	// An API that does not answer, and a handshake that comes late: the
	// tunnel is up when the handshake has come.
	t.Run("a silent API", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		w := testpeer.StartWARP(t)
		wg, _ := oneDevice(t, ctx, w)
		key, _ := base64.StdEncoding.DecodeString(wg["private_key"].(string))
		own, err := ecdh.X25519().NewPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		w.Delay(time.Minute)
		w.WireGuard.Admit(t, nil)
		go func() {
			time.Sleep(time.Second)
			w.WireGuard.Admit(t, own.PublicKey().Bytes())
		}()
		took, err := warmed(t, ctx, wg)
		if err != nil {
			t.Fatalf("after %v: %v", took, err)
		}
		if took > 10*time.Second {
			t.Errorf("took %v: the API was waited for", took)
		}
	})

	// Neither comes: the wait ends when the API's time is up.
	t.Run("nothing answers", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		w := testpeer.StartWARP(t)
		wg, _ := oneDevice(t, ctx, w)
		w.Delay(time.Minute)
		w.WireGuard.Admit(t, nil)
		took, err := warmed(t, ctx, wg)
		if err == nil || !strings.Contains(err.Error(), "no handshake") || !strings.Contains(err.Error(), "asking which tunnel the device is on failed") {
			t.Fatalf("after %v: %v", took, err)
		}
		if took < 8*time.Second || took > 13*time.Second {
			t.Errorf("took %v, with eight seconds for the API", took)
		}
	})
}
