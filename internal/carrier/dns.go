// SPDX-License-Identifier: AGPL-3.0-or-later

// Package carrier holds the bottom stages of a chain: the ones that put
// bytes on the real network.
package carrier

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
)

// DNSName is the name of the DNS carrier in profiles.
const DNSName = "dns"

// DNSSpec registers the DNS carrier: a link that sends DNS messages to a
// set of recursive resolvers.
var DNSSpec = transport.Spec{
	Kind:     transport.KindCarrier,
	Name:     DNSName,
	Provides: transport.CapLink,
	New:      newDNS,
}

type dnsOptions struct {
	Resolvers []string `json:"resolvers"`
	// Fanout sends every query to this many resolvers at once (default 1).
	// More costs bandwidth but rides out lossy or flaky resolvers.
	Fanout int `json:"fanout"`
	// TimeoutMS is how long a query waits for its answer (default 5000).
	TimeoutMS int `json:"timeout_ms"`
	// Fingerprint is the TLS client imitated towards tls:// and https://
	// resolvers: chrome (the default), firefox, safari, or go for Go's
	// own handshake.
	Fingerprint string `json:"fingerprint"`
	// RateLimit is the most queries per second sent to any one resolver
	// (default: no limit). Queries beyond it are dropped like packets on
	// a full link.
	RateLimit int `json:"rate_limit"`
	// Cover, if present, adds cover traffic: ordinary lookups of common
	// names at random intervals.
	Cover *coverOptions `json:"cover"`
	// Fragment, Pins, CA and ECH are read by TLSOptions.
	Fragment json.RawMessage   `json:"fragment"`
	Pins     []string          `json:"pins"`
	CA       string            `json:"ca"`
	ECH      map[string]string `json:"ech"`
}

// TLSOptions reads what a DNS carrier's options say of the connections
// to its TLS and HTTPS resolvers:
//
//   - "fingerprint": the browser whose handshake is imitated;
//   - "fragment": how the ClientHello is cut into pieces (tlsfrag): in
//     pieces as tlsfrag.Default says unless false, or of the sizes given;
//   - "pins": keys, in hex, the SHA-256 of a SubjectPublicKeyInfo, that a
//     resolver may present in place of a certificate an authority signed
//     for its name;
//   - "ca": certificates in PEM of authorities trusted besides the
//     system's, for resolvers of one's own;
//   - "ech": ECH configurations, in base64 (an ECHConfigList, as a DNS
//     HTTPS record gives it), by the name a resolver is asked by.
func TLSOptions(raw json.RawMessage) (Options, error) {
	var o struct {
		Fingerprint string            `json:"fingerprint"`
		Fragment    json.RawMessage   `json:"fragment"`
		Pins        []string          `json:"pins"`
		CA          string            `json:"ca"`
		ECH         map[string]string `json:"ech"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &o); err != nil {
			return Options{}, err
		}
	}
	var out Options
	var err error
	if out.Fingerprint, err = ParseFingerprint(o.Fingerprint); err != nil {
		return Options{}, err
	}
	if out.Fragment, err = tlsfrag.Parse(o.Fragment, &tlsfrag.Default); err != nil {
		return Options{}, fmt.Errorf("fragment: %v", err)
	}
	for _, p := range o.Pins {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != sha256.Size {
			return Options{}, fmt.Errorf("pins: %q is not the SHA-256 of a key in hex", p)
		}
		out.Pins = append(out.Pins, [32]byte(b))
	}
	if o.CA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(o.CA)) {
			return Options{}, errors.New("ca: no certificate in PEM")
		}
		out.Roots = roots
	}
	for name, config := range o.ECH {
		b, err := base64.StdEncoding.DecodeString(config)
		if err != nil || len(b) < 4 {
			return Options{}, fmt.Errorf("ech: the configuration of %q is not an ECHConfigList in base64", name)
		}
		if out.ECH == nil {
			out.ECH = map[string][]byte{}
		}
		out.ECH[strings.ToLower(name)] = b
	}
	return out, nil
}

// DNS is the DNS carrier stage.
type DNS struct {
	resolvers []Endpoint
	cfg       poolConfig
}

func newDNS(_ context.Context, env transport.Env, _ transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	var opts dnsOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	d, err := NewDNS(opts.Resolvers)
	if err != nil {
		return nil, err
	}
	if opts.Fanout < 0 || opts.TimeoutMS < 0 || opts.RateLimit < 0 {
		return nil, fmt.Errorf("%w: fanout, timeout_ms and rate_limit must not be negative", transport.ErrBadOptions)
	}
	d.cfg.rate = opts.RateLimit
	if opts.Cover != nil {
		cover, err := newCoverConfig(*opts.Cover)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", transport.ErrBadOptions, err)
		}
		d.cfg.cover = cover
	}
	tlsOptions, err := TLSOptions(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", transport.ErrBadOptions, err)
	}
	d.cfg.options = tlsOptions
	if opts.Fanout > 0 {
		d.cfg.fanout = opts.Fanout
	}
	if opts.TimeoutMS > 0 {
		d.cfg.timeout = time.Duration(opts.TimeoutMS) * time.Millisecond
	}
	if env.Logger != nil {
		d.cfg.log = env.Logger.With("component", "carrier")
	}
	return d, nil
}

// NewDNS returns a DNS carrier for resolvers in any form ParseResolver
// reads. Duplicates are removed.
func NewDNS(resolvers []string) (*DNS, error) {
	if len(resolvers) == 0 {
		return nil, fmt.Errorf("%w: no resolvers", ErrBadResolver)
	}
	d := &DNS{cfg: poolConfig{fanout: 1, timeout: defaultQueryTimeout, log: slog.New(slog.DiscardHandler)}}
	seen := make(map[Endpoint]bool)
	for _, r := range resolvers {
		e, err := ParseResolver(r)
		if err != nil {
			return nil, err
		}
		if !seen[e] {
			seen[e] = true
			d.resolvers = append(d.resolvers, e)
		}
	}
	return d, nil
}

func (d *DNS) Name() string                       { return DNSName }
func (d *DNS) Capabilities() transport.Capability { return transport.CapLink }
func (d *DNS) Close() error                       { return nil }

// OpenLink returns a link that sends each query to the healthiest
// resolvers and accepts only the answers that match. Resolvers that stop
// answering are set aside and probed again later.
func (d *DNS) OpenLink(_ context.Context) (net.PacketConn, error) {
	return newPool(d.resolvers, d.cfg), nil
}
