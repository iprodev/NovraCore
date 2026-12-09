// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeAPI answers like the registration API is known to. It records what
// it was asked.
type fakeAPI struct {
	mu       sync.Mutex
	requests []string       // "METHOD path"
	posted   map[string]any // body of the registration
	patched  map[string]any // body of the update
	auth     string         // Authorization of the update
	wrong    []string       // headers that were not as expected

	// answer is the registration answer; status, if not 0, replaces 200.
	answer string
	status int
	// masque is the answer to a MASQUE enrolment.
	masque string
	// device is what the API says of the device now.
	device string
}

const goodAnswer = `{
  "id": "device-1", "token": "secret-token", "type": "a", "extra": {"ignored": true},
  "account": {"id": "account-1", "account_type": "free"},
  "config": {
    "client_id": "AQID",
    "peers": [{"public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
               "endpoint": {"v4": "162.159.192.5:0", "v6": "[2606:4700:d0::a29f:c005]:0", "host": "engage.cloudflareclient.com:2408"}}],
    "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a36:df92:102a:9602:fa18"}}
  }
}`

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	for header, want := range map[string]string{
		"User-Agent": userAgent, "CF-Client-Version": clientVersion, "Content-Type": "application/json; charset=UTF-8",
	} {
		if got := r.Header.Get(header); got != want {
			f.wrong = append(f.wrong, header+": "+got)
		}
	}
	body, _ := io.ReadAll(r.Body)
	var parsed map[string]any
	json.Unmarshal(body, &parsed)
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/"+apiVersion+"/reg":
		f.posted = parsed
		if f.status != 0 {
			w.WriteHeader(f.status)
		}
		io.WriteString(w, f.answer)
	case r.Method == http.MethodPatch && r.URL.Path == "/"+apiVersion+"/reg/device-1":
		f.patched, f.auth = parsed, r.Header.Get("Authorization")
		if f.status != 0 {
			w.WriteHeader(f.status)
			return
		}
		switch parsed["tunnel_type"] {
		case "masque":
			// A MASQUE enrolment is answered like a registration, with
			// the MASQUE endpoint, and so is every question about the
			// device from then on.
			f.device = f.masque
		case "wireguard":
			f.device = f.answer
		default:
			io.WriteString(w, `{"id": "device-1", "warp_enabled": true}`)
			return
		}
		io.WriteString(w, f.device)
	case r.Method == http.MethodGet && r.URL.Path == "/"+apiVersion+"/reg/device-1":
		f.auth = r.Header.Get("Authorization")
		if len(body) != 0 {
			f.wrong = append(f.wrong, "a body with GET")
		}
		if f.device == "" {
			f.device = f.answer
		}
		io.WriteString(w, f.device)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestRegister(t *testing.T) {
	api := &fakeAPI{answer: goodAnswer}
	srv := httptest.NewServer(api)
	defer srv.Close()

	d, err := (&Client{BaseURL: srv.URL}).Register(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(api.requests, ", "); got != "POST /v0a4471/reg, PATCH /v0a4471/reg/device-1" {
		t.Errorf("requests: %s", got)
	}
	if len(api.wrong) != 0 {
		t.Errorf("headers: %v", api.wrong)
	}

	// What was sent: a fresh WireGuard key and the fields the API wants.
	key, _ := base64.StdEncoding.DecodeString(api.posted["key"].(string))
	if len(key) != 32 || len(d.PrivateKey) != 32 {
		t.Errorf("registered a key of %d bytes for a private key of %d", len(key), len(d.PrivateKey))
	}
	for field, want := range map[string]string{
		"key_type": "curve25519", "tunnel_type": "wireguard", "model": "PC", "locale": "en_US", "install_id": "", "fcm_token": "",
	} {
		if got, ok := api.posted[field].(string); !ok || got != want {
			t.Errorf("registration field %s = %v, want %q", field, api.posted[field], want)
		}
	}
	if tos, _ := api.posted["tos"].(string); len(tos) != 24 || !strings.HasSuffix(tos, "Z") {
		t.Errorf("tos = %q", tos)
	}
	if serial, _ := api.posted["serial_number"].(string); len(serial) != 16 {
		t.Errorf("serial_number = %q", serial)
	}
	if api.auth != "Bearer secret-token" || api.patched["warp_enabled"] != true {
		t.Errorf("update: Authorization %q, body %v", api.auth, api.patched)
	}

	// What came back.
	if d.ID != "device-1" || d.Token != "secret-token" || d.Endpoint.String() != "162.159.192.5:2408" ||
		d.Reserved != [3]byte{1, 2, 3} || len(d.PeerPublicKey) != 32 ||
		len(d.Addresses) != 2 || d.Addresses[0].String() != "172.16.0.2" || !d.Addresses[1].Is6() {
		t.Errorf("device %+v", d)
	}

	// Two registrations do not share a key.
	again, err := (&Client{BaseURL: srv.URL}).Register(context.Background())
	if err != nil || string(again.PrivateKey) == string(d.PrivateKey) {
		t.Errorf("second registration: %v, same key: %v", err, err == nil)
	}
}

func TestRegisterFailures(t *testing.T) {
	cases := map[string]struct {
		status int
		answer string
		want   string
	}{
		"refused":           {429, `{"success": false, "errors": [{"code": 1015, "message": "Too many requests"}]}`, "Too many requests (code 1015)"},
		"blocked":           {403, `error code: 1020`, "HTTP 403: error code: 1020"},
		"not JSON":          {0, `<html>`, "not what was expected"},
		"no peer":           {0, `{"id": "device-1", "token": "t", "config": {"interface": {"addresses": {"v4": "172.16.0.2"}}}}`, "no usable peer"},
		"no token":          {0, strings.Replace(goodAnswer, `"token": "secret-token",`, "", 1), "no usable device ID and token"},
		"bad key":           {0, strings.Replace(goodAnswer, "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=", "AAAA", 1), "no usable peer key"},
		"bad endpoint":      {0, strings.Replace(goodAnswer, "162.159.192.5:0", "engage:0", 1), "no usable endpoint"},
		"no addresses":      {0, strings.Replace(strings.Replace(goodAnswer, `"v4": "172.16.0.2", `, "", 1), `"v6": "2606:4700:110:8a36:df92:102a:9602:fa18"`, "", 1), "no usable tunnel address"},
		"strange client ID": {0, strings.Replace(goodAnswer, "AQID", "AQIDBA==", 1), "no usable client ID"},
	}
	for name, tc := range cases {
		api := &fakeAPI{answer: tc.answer, status: tc.status}
		srv := httptest.NewServer(api)
		_, err := (&Client{BaseURL: srv.URL}).Register(context.Background())
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error %v, want one about %q", name, err, tc.want)
		}
		if (tc.status != 0) != errors.Is(err, ErrAPI) {
			t.Errorf("%s: ErrAPI is %v", name, errors.Is(err, ErrAPI))
		}
		if errors.Is(err, ErrBadKey) {
			t.Errorf("%s: taken for a refused key", name)
		}
	}

	// A key the API calls invalid is told apart from its other refusals:
	// there is something to do about that one.
	api := &fakeAPI{answer: `{"success": false, "errors": [{"code": 1001, "message": "Invalid public key"}]}`, status: 400}
	srv := httptest.NewServer(api)
	defer srv.Close()
	_, err := (&Client{BaseURL: srv.URL}).Register(context.Background())
	if !errors.Is(err, ErrBadKey) || !errors.Is(err, ErrAPI) || !strings.Contains(err.Error(), "HTTP 400: Invalid public key (code 1001)") {
		t.Errorf("a refused key: %v", err)
	}
}

func TestEnrollMASQUE(t *testing.T) {
	// The endpoint's key, the way the API gives it for a MASQUE device.
	endpointKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&endpointKey.PublicKey)
	inPEM, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})))
	answer := func(publicKey string) string {
		return `{"id": "device-1",
	  "config": {"peers": [{"public_key": ` + publicKey + `, "endpoint": {"v4": "162.159.198.2:0"}}],
	             "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a36:df92:102a:9602:fa18"}}}}`
	}
	api := &fakeAPI{answer: goodAnswer, masque: answer(string(inPEM))}
	srv := httptest.NewServer(api)
	defer srv.Close()
	client := &Client{BaseURL: srv.URL}
	d, err := client.Register(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	m, err := client.EnrollMASQUE(context.Background(), d.ID, d.Token, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m.Endpoint.String() != "162.159.198.2:443" || len(m.Addresses) != 2 {
		t.Errorf("MASQUE device %+v", m)
	}
	// The endpoint's key comes back as the pin a certificate with that
	// key has.
	if pin := sha256.Sum256(spki); !bytes.Equal(m.EndpointPin, pin[:]) {
		t.Errorf("endpoint pin %x, want %x", m.EndpointPin, pin)
	}
	// What went up is the public half of the key that came back, as
	// SubjectPublicKeyInfo, under the bearer token.
	key, err := x509.ParsePKCS8PrivateKey(m.PrivateKey)
	if err != nil {
		t.Fatalf("private key: %v", err)
	}
	want, _ := x509.MarshalPKIXPublicKey(&key.(*ecdsa.PrivateKey).PublicKey)
	if api.patched["key"] != base64.StdEncoding.EncodeToString(want) || api.patched["key_type"] != "secp256r1" ||
		api.patched["tunnel_type"] != "masque" || api.auth != "Bearer secret-token" {
		t.Errorf("enrolment: Authorization %q, body %v", api.auth, api.patched)
	}

	// A key that cannot be read is no reason to fail: the tunnel has the
	// pins it knows.
	for _, key := range []string{`""`, `"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="`, `"-----BEGIN PUBLIC KEY-----\nMFkw\n-----END PUBLIC KEY-----\n"`} {
		api.masque = answer(key)
		m, err := client.EnrollMASQUE(context.Background(), d.ID, d.Token, nil)
		if err != nil || m.EndpointPin != nil {
			t.Errorf("endpoint key %s: pin %x, %v", key, m.EndpointPin, err)
		}
	}

	api.masque = `{"id": "device-1", "config": {"peers": [], "interface": {"addresses": {"v4": "172.16.0.2"}}}}`
	if _, err := client.EnrollMASQUE(context.Background(), d.ID, d.Token, nil); err == nil || !strings.Contains(err.Error(), "no usable peer") {
		t.Errorf("enrolment answered without a peer: %v", err)
	}
}

func TestOneDeviceTwoTunnels(t *testing.T) {
	ctx := context.Background()
	endpointKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&endpointKey.PublicKey)
	inPEM, _ := json.Marshal(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})))
	api := &fakeAPI{answer: goodAnswer, masque: `{"id": "device-1",
	  "config": {"peers": [{"public_key": ` + string(inPEM) + `, "endpoint": {"v4": "162.159.198.2:0"}}],
	             "interface": {"addresses": {"v4": "172.16.0.2"}}}}`}
	srv := httptest.NewServer(api)
	defer srv.Close()
	client := &Client{BaseURL: srv.URL}
	d, err := client.Register(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// A new device is on WireGuard.
	if masque, err := client.OnMASQUE(ctx, d.ID, d.Token); err != nil || masque {
		t.Errorf("a new device: on MASQUE %v, %v", masque, err)
	}
	if api.auth != "Bearer secret-token" || len(api.wrong) != 0 {
		t.Errorf("asking for the device: Authorization %q, wrong %v", api.auth, api.wrong)
	}

	// The key that is enrolled for MASQUE is the one that was given, so
	// that it can be enrolled again when the device has been elsewhere.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		m, err := client.EnrollMASQUE(ctx, d.ID, d.Token, key)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if api.patched["key"] != base64.StdEncoding.EncodeToString(want) {
			t.Errorf("enrolled %v", api.patched["key"])
		}
		back, err := x509.ParsePKCS8PrivateKey(m.PrivateKey)
		if err != nil || !key.Equal(back) {
			t.Errorf("the key that came back is another: %v", err)
		}
		if masque, err := client.OnMASQUE(ctx, d.ID, d.Token); err != nil || !masque {
			t.Errorf("after enrolling for MASQUE: on MASQUE %v, %v", masque, err)
		}
	}

	// And back: the WireGuard key goes up as WireGuard writes keys.
	public := bytes.Repeat([]byte{7}, 32)
	if err := client.EnrollWireGuard(ctx, d.ID, d.Token, public); err != nil {
		t.Fatal(err)
	}
	if api.patched["key"] != base64.StdEncoding.EncodeToString(public) || api.patched["key_type"] != "curve25519" ||
		api.patched["tunnel_type"] != "wireguard" || api.auth != "Bearer secret-token" {
		t.Errorf("enrolment: Authorization %q, body %v", api.auth, api.patched)
	}
	if masque, err := client.OnMASQUE(ctx, d.ID, d.Token); err != nil || masque {
		t.Errorf("after enrolling for WireGuard: on MASQUE %v, %v", masque, err)
	}

	// What the API refuses is an error that says so.
	api.status = http.StatusTooManyRequests
	if err := client.EnrollWireGuard(ctx, d.ID, d.Token, public); !errors.Is(err, ErrAPI) {
		t.Errorf("a refused enrolment: %v", err)
	}
	if _, err := client.EnrollMASQUE(ctx, d.ID, d.Token, key); !errors.Is(err, ErrAPI) {
		t.Errorf("a refused enrolment: %v", err)
	}
}
