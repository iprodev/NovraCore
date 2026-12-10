// SPDX-License-Identifier: AGPL-3.0-or-later

package discover

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/warp"
)

// ErrNoWireGuard is what WireGuardOf says of a chain that is not WARP over
// WireGuard straight over the network.
var ErrNoWireGuard = errors.New("discover: the chain is no WARP over WireGuard from here")

// WireGuard is what a search needs to know of a chain that reaches WARP
// over WireGuard straight over the network: its endpoint, the noise it
// sends, and what proves the device's handshake.
type WireGuard struct {
	Endpoint netip.AddrPort
	Noise    warp.Noise
	prober   warp.Prober
	device   *struct {
		ID    string `json:"id"`
		Token string `json:"token"`
		API   string `json:"api"`
	}
}

// WireGuardOf returns the WireGuard of a chain whose exit is warp-wg, on
// the direct carrier with no exit between, and whose endpoint is an
// address; otherwise ErrNoWireGuard. Through another exit the endpoint is
// reached from the far end, and nothing can be found from here.
func WireGuardOf(c config.Chain) (WireGuard, error) {
	if c.Exit.Type != exit.WarpWGName || c.Carrier.Type != carrier.DirectName || len(c.Via) > 0 || c.Session != nil || c.Wire != nil {
		return WireGuard{}, ErrNoWireGuard
	}
	var o struct {
		PrivateKey    string `json:"private_key"`
		PeerPublicKey string `json:"peer_public_key"`
		Endpoint      string `json:"endpoint"`
		Reserved      []int  `json:"reserved"`
		Device        *struct {
			ID    string `json:"id"`
			Token string `json:"token"`
			API   string `json:"api"`
		} `json:"device"`
	}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &o); err != nil {
		return WireGuard{}, fmt.Errorf("discover: the exit: %w", err)
	}
	endpoint, err := netip.ParseAddrPort(o.Endpoint)
	if err != nil {
		return WireGuard{}, ErrNoWireGuard
	}
	w := WireGuard{Endpoint: endpoint, device: o.Device}
	if w.prober.PrivateKey, err = base64.StdEncoding.DecodeString(o.PrivateKey); err != nil {
		return WireGuard{}, fmt.Errorf("discover: the exit's private key: %w", err)
	}
	if w.prober.PeerPublicKey, err = base64.StdEncoding.DecodeString(o.PeerPublicKey); err != nil {
		return WireGuard{}, fmt.Errorf("discover: the exit's peer key: %w", err)
	}
	for i := 0; i < len(o.Reserved) && i < 3; i++ {
		w.prober.Reserved[i] = byte(o.Reserved[i])
	}
	if w.Noise, err = exit.WireGuardNoise(c.Exit.Options); err != nil {
		return WireGuard{}, fmt.Errorf("discover: the exit's noise: %w", err)
	}
	return w, nil
}

// Answers reports whether the endpoint answers the device's handshake,
// with the noise the chain sends, within timeout. The handshake is sent
// again halfway through if nothing came, as one datagram can be lost; and
// a cookie reply counts, which an endpoint under load, or one that limits
// handshakes from here, sends instead of its response: the tunnel answers
// it with the handshake again. A search counts only a response.
func (w WireGuard) Answers(ctx context.Context, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	p := w.prober
	p.Noise = w.Noise
	p.Resend = timeout / 2
	_, err := p.Probe(ctx, w.Endpoint)
	return err == nil || errors.Is(err, warp.ErrUnderLoad)
}

// ToWireGuard brings the device back to WireGuard if the API says it is
// on MASQUE, as the WireGuard exit would: no endpoint answers a device
// whose WireGuard key Cloudflare no longer has. It reports whether the
// device was moved. A link that does not name its device moves nothing.
func (w WireGuard) ToWireGuard(ctx context.Context) (bool, error) {
	d := w.device
	if d == nil || d.ID == "" || d.Token == "" || !exit.PlausibleAPI(d.API) {
		return false, nil
	}
	api := &warp.Client{BaseURL: d.API}
	onMASQUE, err := api.OnMASQUE(ctx, d.ID, d.Token)
	if err != nil || !onMASQUE {
		return false, err
	}
	public, err := (&warp.Device{PrivateKey: w.prober.PrivateKey}).PublicKey()
	if err != nil {
		return false, err
	}
	return true, api.EnrollWireGuard(ctx, d.ID, d.Token, public)
}

// ErrNotTheDevice is what BackToMASQUE says of a chain that is not over
// MASQUE with the same device.
var ErrNotTheDevice = errors.New("discover: the chain is not over MASQUE with the same device")

// BackToMASQUE puts the device back on the MASQUE key of chain c, which is
// to be over MASQUE with the same device; it reports whether it did. It is
// for a device that ToWireGuard moved for a search that found nothing.
func (w WireGuard) BackToMASQUE(ctx context.Context, c config.Chain) (bool, error) {
	d := w.device
	if d == nil || d.ID == "" || d.Token == "" || !exit.PlausibleAPI(d.API) {
		return false, nil
	}
	if c.Exit.Type != exit.WarpMASQUEName && c.Exit.Type != exit.WarpMASQUEH2Name {
		return false, ErrNotTheDevice
	}
	var o struct {
		PrivateKey string `json:"private_key"`
		Device     *struct {
			ID string `json:"id"`
		} `json:"device"`
	}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &o); err != nil || o.Device == nil || o.Device.ID != d.ID {
		return false, ErrNotTheDevice
	}
	der, err := base64.StdEncoding.DecodeString(o.PrivateKey)
	if err != nil {
		return false, fmt.Errorf("discover: the MASQUE key: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return false, fmt.Errorf("discover: the MASQUE key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return false, errors.New("discover: the MASQUE key is not an ECDSA key")
	}
	api := &warp.Client{BaseURL: d.API}
	if _, err := api.EnrollMASQUE(ctx, d.ID, d.Token, key); err != nil {
		return false, err
	}
	return true, nil
}

// Noises are the kinds of noise a search tries, in this order, after the
// chain's own: the first datagram as the first packet of a QUIC
// connection, which a third-party scanner finds does the most, then as a
// DNS question, then as a STUN request, then random bytes alone, then none
// at all.
func Noises() []warp.Noise {
	quic, dns, stun, none := warp.DefaultNoise, warp.DefaultNoise, warp.DefaultNoise, warp.Noise{}
	quic.First, dns.First, stun.First = warp.NoiseQUIC, warp.NoiseDNS, warp.NoiseSTUN
	return []warp.Noise{quic, dns, stun, warp.DefaultNoise, none}
}

// FoundWireGuard is an endpoint that answered the device's handshake, and
// the noise it answered with.
type FoundWireGuard struct {
	Endpoint netip.AddrPort
	Noise    warp.Noise
	RTT      time.Duration
}

// FindWireGuard looks for an endpoint that answers the device's handshake:
// the chain's own with each other kind of noise of Noises, then the
// candidates with the chain's noise and then with each of the others. The
// probes are started in that order, warp.ProbeInterval apart (each newer
// than the last, as a responder insists), each given timeout to be
// answered; Settle after the first answer the search ends, with the answer
// that came the fastest. It reports false when none came before ctx ended.
func (w WireGuard) FindWireGuard(ctx context.Context, candidates []netip.AddrPort, timeout time.Duration) (FoundWireGuard, bool) {
	noises := []warp.Noise{w.Noise}
	for _, n := range Noises() {
		if n != w.Noise {
			noises = append(noises, n)
		}
	}
	type probe struct {
		endpoint netip.AddrPort
		noise    warp.Noise
	}
	var probes []probe
	// Where only the handshake as it is sent is stopped, the chain's own
	// endpoint answers with other noise.
	for _, n := range noises[1:] {
		probes = append(probes, probe{w.Endpoint, n})
	}
	for _, n := range noises {
		for _, e := range candidates {
			probes = append(probes, probe{e, n})
		}
	}

	found := make([]FoundWireGuard, len(probes))
	for i, pr := range probes {
		found[i] = FoundWireGuard{Endpoint: pr.endpoint, Noise: pr.noise}
	}
	return fastest(ctx, found, func(ctx context.Context, f FoundWireGuard) (FoundWireGuard, bool) {
		p := w.prober
		p.Noise = f.Noise
		pctx, stop := context.WithTimeout(ctx, timeout)
		defer stop()
		rtt, err := p.Probe(pctx, f.Endpoint)
		f.RTT = rtt
		return f, err == nil
	}, func(f FoundWireGuard) time.Duration { return f.RTT })
}

// Strings writes what was found as a memory keeps it: the endpoint, and
// the noise as the exit's options say it.
func (f FoundWireGuard) Strings() []string {
	noise, _ := json.Marshal(noiseOptions(f.Noise))
	return []string{f.Endpoint.String(), string(noise)}
}

// WithWireGuard returns c with the endpoint and the noise found, as
// Strings wrote them, in its exit's options.
func WithWireGuard(c config.Chain, found []string) (config.Chain, error) {
	if len(found) != 2 {
		return c, errors.New("discover: what was found for WireGuard is an endpoint and its noise")
	}
	if _, err := netip.ParseAddrPort(found[0]); err != nil {
		return c, fmt.Errorf("discover: the endpoint found: %w", err)
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(orEmpty(c.Exit.Options), &fields); err != nil {
		return c, err
	}
	endpoint, _ := json.Marshal(found[0])
	fields["endpoint"], fields["noise"] = endpoint, json.RawMessage(found[1])
	raw, err := json.Marshal(fields)
	if err != nil {
		return c, err
	}
	out := c
	out.Exit = config.Stage{Type: c.Exit.Type, Options: raw}
	if _, err := WireGuardOf(out); err != nil {
		return c, err
	}
	return out, nil
}

// noiseOptions writes n as the WireGuard exit's options say noise.
func noiseOptions(n warp.Noise) map[string]any {
	o := map[string]any{"count": n.Count}
	if n.First != "" {
		o["first"] = n.First
	}
	if n.Count > 0 {
		o["size"] = []int{n.MinSize, n.MaxSize}
		o["delay_ms"] = []int{int(n.MinDelay / time.Millisecond), int(n.MaxDelay / time.Millisecond)}
	}
	return o
}
