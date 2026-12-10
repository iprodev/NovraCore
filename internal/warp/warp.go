// SPDX-License-Identifier: AGPL-3.0-or-later

// Package warp registers devices with Cloudflare WARP.
//
// The registration API is not published. What is here is what the WARP
// clients are known to send and receive; docs/protocols/warp.md has the
// details and what could not be verified.
package warp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/tlsfrag"
)

const (
	// DefaultAPI is where Cloudflare serves the registration API.
	DefaultAPI = "https://api.cloudflareclient.com"
	// apiVersion is the API version in the path, and clientVersion and
	// userAgent the client the requests say they come from.
	apiVersion    = "v0a4471"
	clientVersion = "a-6.35-4471"
	userAgent     = "WARP for Android"
	// DefaultPort is the UDP port WARP's WireGuard endpoints listen on;
	// the API gives their addresses with port 0. MASQUEPort is the one
	// its MASQUE endpoints listen on.
	DefaultPort = 2408
	MASQUEPort  = 443
	// maxResponse bounds what is read of a response.
	maxResponse = 1 << 20
	keySize     = 32
)

// DefaultMASQUEEndpoint is the MASQUE endpoint WARP's clients go to when
// the API has named none.
var DefaultMASQUEEndpoint = netip.AddrPortFrom(netip.AddrFrom4([4]byte{162, 159, 198, 1}), MASQUEPort)

// Device is a registered device: what a WireGuard tunnel to WARP needs.
type Device struct {
	// ID and Token identify the device to the API.
	ID    string
	Token string
	// PrivateKey is the device's WireGuard key; PeerPublicKey is WARP's.
	PrivateKey    []byte
	PeerPublicKey []byte
	// Endpoint is where WARP's WireGuard endpoint is, by address.
	Endpoint netip.AddrPort
	// Addresses are the device's addresses inside the tunnel.
	Addresses []netip.Addr
	// Reserved are the bytes that go in the reserved field of every
	// WireGuard message.
	Reserved [3]byte
}

// PublicKey returns the public half of the device's WireGuard key, which is
// what the API knows the device by while it is on WireGuard.
func (d *Device) PublicKey() ([]byte, error) {
	key, err := ecdh.X25519().NewPrivateKey(d.PrivateKey)
	if err != nil {
		return nil, err
	}
	return key.PublicKey().Bytes(), nil
}

// Client talks to the registration API.
type Client struct {
	// BaseURL is the API's address; empty means DefaultAPI.
	BaseURL string
	// Dial, if set, makes the connections to the API, for example
	// through a tunnel when the API cannot be reached directly.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)

	// roots, in tests, are the authorities the API's certificate is
	// checked against in place of the system's.
	roots *x509.CertPool
}

var (
	// ErrAPI is wrapped by every error the API itself reported.
	ErrAPI = errors.New("warp: the API refused")
	// ErrBadKey is wrapped as well when what the API refused is the key
	// it was given. It is known to do so; when, is not.
	ErrBadKey = errors.New("warp: the API does not take this key")
)

// codeInvalidPublicKey is the code the API refuses a key with.
const codeInvalidPublicKey = 1001

// apiError is a refusal of the API's.
type apiError struct {
	status, code int
	message      string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%v: HTTP %d: %s", ErrAPI, e.status, e.message)
}

func (e *apiError) Is(target error) bool {
	return target == ErrAPI || (target == ErrBadKey && e.code == codeInvalidPublicKey)
}

// http returns the client calls are made with: over c.Dial, or straight
// over the network, where with fragment the ClientHello goes in pieces
// (tlsfrag).
func (c *Client) http(fragment bool) *http.Client {
	dial := c.Dial
	if dial == nil {
		dial = sockmark.Dialer().DialContext
		if fragment {
			direct := dial
			dial = func(ctx context.Context, network, address string) (net.Conn, error) {
				return tlsfrag.Dialer(func(ctx context.Context) (net.Conn, error) { return direct(ctx, network, address) }, tlsfrag.Default)(ctx)
			}
		}
	}
	return &http.Client{
		Timeout: 2 * time.Minute, // generous: the path may be a slow tunnel
		Transport: &http.Transport{
			DialContext: dial,
			// The API is known to turn away TLS handshakes unlike its
			// own client's; TLS 1.2 is what has kept working for
			// third-party clients.
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, RootCAs: c.roots},
		},
	}
}

// registration is the body of a registration request.
type registration struct {
	Key          string `json:"key"`
	InstallID    string `json:"install_id"`
	FCMToken     string `json:"fcm_token"`
	TOS          string `json:"tos"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	OSVersion    string `json:"os_version"`
	KeyType      string `json:"key_type"`
	TunnelType   string `json:"tunnel_type"`
	Locale       string `json:"locale"`
}

// account is what the API answers a registration with, as far as it is
// used.
type account struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		ClientID string `json:"client_id"`
		Peers    []struct {
			PublicKey string `json:"public_key"`
			Endpoint  struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"endpoint"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// Register creates a new device with a fresh key and turns WARP on for it.
// Registering accepts Cloudflare's terms of service for WARP on behalf of
// whoever runs it.
func (c *Client) Register(ctx context.Context) (*Device, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	var acc account
	err = c.call(ctx, http.MethodPost, "/reg", "", registration{
		Key:          base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		TOS:          time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Model:        "PC",
		SerialNumber: hex.EncodeToString(serial),
		KeyType:      "curve25519",
		TunnelType:   "wireguard",
		Locale:       "en_US",
	}, &acc)
	if err != nil {
		return nil, err
	}
	d, err := acc.device(key.Bytes())
	if err != nil {
		return nil, err
	}
	enable := map[string]bool{"warp_enabled": true}
	if err := c.call(ctx, http.MethodPatch, "/reg/"+d.ID, d.Token, enable, nil); err != nil {
		return nil, fmt.Errorf("turning WARP on for the new device: %w", err)
	}
	return d, nil
}

// unusable reports a part of the API's answer that cannot be used.
func unusable(what string) error {
	return fmt.Errorf("warp: the API's answer has no usable %s", what)
}

// endpoint returns the address of the first peer in the answer, on port if
// the answer names none.
func (a *account) endpoint(port uint16) (netip.AddrPort, error) {
	if len(a.Config.Peers) == 0 {
		return netip.AddrPort{}, unusable("peer")
	}
	endpoint, err := netip.ParseAddrPort(a.Config.Peers[0].Endpoint.V4)
	if err != nil {
		return netip.AddrPort{}, unusable("endpoint")
	}
	if endpoint.Port() == 0 {
		endpoint = netip.AddrPortFrom(endpoint.Addr(), port)
	}
	return endpoint, nil
}

// addresses returns the device's addresses inside the tunnel.
func (a *account) addresses() ([]netip.Addr, error) {
	var out []netip.Addr
	for _, s := range []string{a.Config.Interface.Addresses.V4, a.Config.Interface.Addresses.V6} {
		if s == "" {
			continue
		}
		ip, err := netip.ParseAddr(s)
		if err != nil {
			return nil, unusable("tunnel address")
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, unusable("tunnel address")
	}
	return out, nil
}

// device checks the API's answer and takes from it what a tunnel needs.
func (a *account) device(private []byte) (*Device, error) {
	bad := unusable
	if a.ID == "" || a.Token == "" {
		return nil, bad("device ID and token")
	}
	endpoint, err := a.endpoint(DefaultPort)
	if err != nil {
		return nil, err
	}
	public, err := base64.StdEncoding.DecodeString(a.Config.Peers[0].PublicKey)
	if err != nil || len(public) != keySize {
		return nil, bad("peer key")
	}
	d := &Device{ID: a.ID, Token: a.Token, PrivateKey: private, PeerPublicKey: public, Endpoint: endpoint}
	if d.Addresses, err = a.addresses(); err != nil {
		return nil, err
	}
	// The client ID is three bytes; they are the reserved bytes.
	if a.Config.ClientID != "" {
		id, err := base64.StdEncoding.DecodeString(a.Config.ClientID)
		if err != nil || len(id) != len(d.Reserved) {
			return nil, bad("client ID")
		}
		copy(d.Reserved[:], id)
	}
	return d, nil
}

// MASQUE is what a MASQUE tunnel to WARP needs for a device.
type MASQUE struct {
	// PrivateKey is the device's second key, an ECDSA P-256 key in
	// PKCS #8 form. The endpoint knows the device by it.
	PrivateKey []byte
	// Endpoint is where WARP's MASQUE endpoint is, by address.
	Endpoint netip.AddrPort
	// Addresses are the device's addresses inside the tunnel.
	Addresses []netip.Addr
	// EndpointPin is the SHA-256 of the SubjectPublicKeyInfo of the key
	// the API says the endpoint presents, or nil if it named none that
	// can be read. No authority signs the endpoint's certificate, so
	// this is what there is to know it by.
	EndpointPin []byte
}

// EnrollMASQUE makes key the device's key and MASQUE its tunnel, and returns
// what a MASQUE tunnel needs; without a key a fresh one is made. A device
// has one key at a time at Cloudflare: from here on its WireGuard key is
// not known, until EnrollWireGuard brings it back.
func (c *Client) EnrollMASQUE(ctx context.Context, id, token string, key *ecdsa.PrivateKey) (*MASQUE, error) {
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, err
		}
	}
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	var acc account
	err = c.call(ctx, http.MethodPatch, "/reg/"+id, token, map[string]string{
		"key":         base64.StdEncoding.EncodeToString(public),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	}, &acc)
	if err != nil {
		return nil, fmt.Errorf("enrolling the MASQUE key: %w", err)
	}
	m := &MASQUE{PrivateKey: private}
	if m.Endpoint, err = acc.endpoint(MASQUEPort); err != nil {
		return nil, err
	}
	if m.Addresses, err = acc.addresses(); err != nil {
		return nil, err
	}
	m.EndpointPin = acc.endpointPin()
	return m, nil
}

// endpointPin returns the SHA-256 of the SubjectPublicKeyInfo of the key
// the answer names for the endpoint, if it names one: for a device on
// MASQUE the peer's key is a public key in PEM, where a device on
// WireGuard has a WireGuard key.
func (a *account) endpointPin() []byte {
	if len(a.Config.Peers) == 0 {
		return nil
	}
	block, _ := pem.Decode([]byte(a.Config.Peers[0].PublicKey))
	if block == nil {
		return nil
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil
	}
	pin := sha256.Sum256(der)
	return pin[:]
}

// EnrollWireGuard makes the WireGuard key with this public half the
// device's key again, and WireGuard its tunnel.
func (c *Client) EnrollWireGuard(ctx context.Context, id, token string, publicKey []byte) error {
	err := c.call(ctx, http.MethodPatch, "/reg/"+id, token, map[string]string{
		"key":         base64.StdEncoding.EncodeToString(publicKey),
		"key_type":    "curve25519",
		"tunnel_type": "wireguard",
	}, nil)
	if err != nil {
		return fmt.Errorf("enrolling the WireGuard key: %w", err)
	}
	return nil
}

// OnMASQUE asks the API which tunnel the device is on: MASQUE, or
// WireGuard. The API says it by the kind of key it names for the peer.
func (c *Client) OnMASQUE(ctx context.Context, id, token string) (bool, error) {
	var acc account
	if err := c.call(ctx, http.MethodGet, "/reg/"+id, token, nil, &acc); err != nil {
		return false, fmt.Errorf("asking for the device: %w", err)
	}
	if len(acc.Config.Peers) == 0 {
		return false, unusable("peer")
	}
	return acc.endpointPin() != nil, nil
}

// EndpointPin asks the API, without changing anything, which key WARP's
// MASQUE endpoints present to the device: the SHA-256 of its
// SubjectPublicKeyInfo. It is nil when the device is on WireGuard, for
// which the API names no such key.
func (c *Client) EndpointPin(ctx context.Context, id, token string) ([]byte, error) {
	var acc account
	if err := c.call(ctx, http.MethodGet, "/reg/"+id, token, nil, &acc); err != nil {
		return nil, fmt.Errorf("asking for the device: %w", err)
	}
	if len(acc.Config.Peers) == 0 {
		return nil, unusable("peer")
	}
	return acc.endpointPin(), nil
}

// call makes one API request with a JSON body and decodes the JSON answer
// into out, if out is not nil.
// firstTry is how long the first of the two ways of reaching the API is
// given: half the time left, or 30 seconds where there is no end to it.
func firstTry(ctx context.Context) time.Duration {
	if deadline, ok := ctx.Deadline(); ok {
		return time.Until(deadline) / 2
	}
	return 30 * time.Second
}

func (c *Client) call(ctx context.Context, method, path, token string, body, out any) error {
	base := c.BaseURL
	if base == "" {
		base = DefaultAPI
	}
	var encoded []byte
	if body != nil {
		var err error
		if encoded, err = json.Marshal(body); err != nil {
			return err
		}
	}
	send := func(ctx context.Context, fragment bool) (*http.Response, error) {
		var payload io.Reader
		if encoded != nil {
			payload = bytes.NewReader(encoded)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(base, "/")+"/"+apiVersion+path, payload)
		if err != nil {
			return nil, err
		}
		// One connection for one call: the calls are few and far
		// between, and the connection may be a stream of a tunnel.
		req.Close = true
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("CF-Client-Version", clientVersion)
		req.Header.Set("Content-Type", "application/json; charset=UTF-8")
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		return c.http(fragment).Do(req)
	}
	var resp *http.Response
	var err error
	if c.Dial != nil {
		resp, err = send(ctx, false)
	} else {
		// Straight over the network the ClientHello goes in pieces
		// first: where the API is filtered by the name it is asked by,
		// as it is in Iran, that is what gets through. Should that
		// fail, it goes once more whole, in the rest of the time.
		first, cancel := context.WithTimeout(ctx, firstTry(ctx))
		resp, err = send(first, true)
		if err != nil && ctx.Err() == nil {
			cancel()
			resp, err = send(ctx, false)
		} else {
			defer cancel()
		}
	}
	if err != nil {
		return fmt.Errorf("warp: reaching the API: %w", err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return fmt.Errorf("warp: reading the API's answer: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		message, code := apiMessage(answer)
		return &apiError{status: resp.StatusCode, code: code, message: message}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("warp: the API's answer is not what was expected: %w", err)
	}
	return nil
}

// apiMessage returns the first error message in an API answer and its code,
// or the start of the answer if it holds none.
func apiMessage(answer []byte) (string, int) {
	var e struct {
		Errors []struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(answer, &e) == nil && len(e.Errors) > 0 {
		return fmt.Sprintf("%s (code %d)", e.Errors[0].Message, e.Errors[0].Code), e.Errors[0].Code
	}
	text := strings.TrimSpace(string(answer))
	if len(text) > 200 {
		text = text[:200] + "…"
	}
	return text, 0
}
