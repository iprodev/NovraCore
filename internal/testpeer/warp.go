// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// WARP is a stand-in for all of WARP a client deals with: the registration
// API and, behind it, a WireGuard endpoint and a MASQUE endpoint. Like
// Cloudflare's, they know one device by one key at a time: the key the API
// was last given, for the tunnel it was given for.
type WARP struct {
	// API is the address of the registration API.
	API       string
	WireGuard *WireGuard
	MASQUE    *MASQUE

	t  testing.TB
	mu sync.Mutex
	// requests is what the API was asked, in order: "register",
	// "enable", "masque", "wireguard", "get".
	requests []string
	tunnel   string // "", "wireguard" or "masque"
	down     bool
	delay    time.Duration
	// once is whether a MASQUE key is taken only the first time it is
	// enrolled, and enrolled the MASQUE keys there have been.
	once     bool
	enrolled map[string]bool
}

// The one device the stand-in has, once it is registered.
const (
	warpDeviceID    = "device-1"
	warpDeviceToken = "token-1"
)

// Requests returns what the API was asked so far, in order.
func (w *WARP) Requests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.requests...)
}

// Tunnel returns the tunnel the device is on: "wireguard", "masque", or
// nothing before it is registered.
func (w *WARP) Tunnel() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tunnel
}

// Down makes the API answer nothing but that it is out of service, or ends
// that.
func (w *WARP) Down(down bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.down = down
}

// Delay makes the API take this long over every answer from now on.
func (w *WARP) Delay(d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.delay = d
}

// KeysOnce makes the API refuse, as an invalid public key, a MASQUE key it
// has enrolled before, or ends that.
func (w *WARP) KeysOnce(on bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.once = on
}

// StartWARP starts the stand-in with no device registered.
func StartWARP(t testing.TB) *WARP {
	t.Helper()
	w := &WARP{t: t, WireGuard: StartWireGuard(t, nil, [3]byte{1, 2, 3}), MASQUE: StartMASQUE(t, nil), enrolled: map[string]bool{}}
	srv := httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(srv.Close)
	w.API = srv.URL
	return w
}

// answer is what the API says of the device, for the tunnel it is on. The
// endpoints are named with their ports, which the real API leaves at zero
// for the client to fill in: the stand-ins are not on the ports WARP is.
func (w *WARP) answer() []byte {
	peer := map[string]any{
		"public_key": base64.StdEncoding.EncodeToString(w.WireGuard.Public),
		"endpoint":   map[string]string{"v4": w.WireGuard.Endpoint},
	}
	if w.tunnel == "masque" {
		peer = map[string]any{"public_key": w.MASQUE.KeyPEM, "endpoint": map[string]string{"v4": w.MASQUE.Endpoint}}
	}
	out, _ := json.Marshal(map[string]any{
		"id": warpDeviceID, "token": warpDeviceToken,
		"config": map[string]any{
			"client_id": "AQID", // the reserved bytes 1, 2, 3
			"peers":     []any{peer},
			"interface": map[string]any{"addresses": map[string]string{"v4": "10.9.0.2"}},
		},
	})
	return out
}

func (w *WARP) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	delay := w.delay
	w.mu.Unlock()
	select {
	case <-time.After(delay):
	case <-r.Context().Done():
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.down {
		rw.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var body struct {
		Key         string `json:"key"`
		KeyType     string `json:"key_type"`
		TunnelType  string `json:"tunnel_type"`
		WarpEnabled *bool  `json:"warp_enabled"`
	}
	raw, _ := io.ReadAll(r.Body)
	json.Unmarshal(raw, &body)
	key, _ := base64.StdEncoding.DecodeString(body.Key)
	path := r.URL.Path[strings.LastIndex(r.URL.Path, "/reg"):]

	if r.Method == http.MethodPost && path == "/reg" {
		if len(key) != 32 || body.KeyType != "curve25519" || body.TunnelType != "wireguard" {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		w.requests = append(w.requests, "register")
		w.tunnel = "wireguard"
		w.WireGuard.Admit(w.t, key)
		w.MASQUE.Admit(nil)
		rw.Write(w.answer())
		return
	}
	if path != "/reg/"+warpDeviceID || w.tunnel == "" {
		rw.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+warpDeviceToken {
		rw.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodGet:
		w.requests = append(w.requests, "get")
	case r.Method == http.MethodPatch && body.WarpEnabled != nil:
		w.requests = append(w.requests, "enable")
	case r.Method == http.MethodPatch && body.KeyType == "secp256r1" && body.TunnelType == "masque":
		parsed, err := x509.ParsePKIXPublicKey(key)
		device, ok := parsed.(*ecdsa.PublicKey)
		if err != nil || !ok {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		w.requests = append(w.requests, "masque")
		if w.once && w.enrolled[body.Key] {
			rw.WriteHeader(http.StatusBadRequest)
			io.WriteString(rw, `{"success": false, "errors": [{"code": 1001, "message": "Invalid public key"}]}`)
			return
		}
		w.enrolled[body.Key] = true
		w.tunnel = "masque"
		w.MASQUE.Admit(device)
		w.WireGuard.Admit(w.t, nil)
	case r.Method == http.MethodPatch && body.KeyType == "curve25519" && body.TunnelType == "wireguard" && len(key) == 32:
		w.requests = append(w.requests, "wireguard")
		w.tunnel = "wireguard"
		w.WireGuard.Admit(w.t, key)
		w.MASQUE.Admit(nil)
	default:
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	rw.Write(w.answer())
}
