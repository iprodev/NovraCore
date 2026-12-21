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
	"maps"
	"math"
	"net"
	"slices"
	"strings"
	"sync"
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
	// Records are the record types resolvers start in, where the wire
	// lets the carrier choose: by resolver as written, "txt", "aaaa" or
	// "a" (what was found for them on this network before).
	Records map[string]string `json:"records"`
	// Bans are what was found of the services' limits on this network
	// before: by service (ServiceOf), the rate it banned the device at
	// and when, as BanNote.String writes it; a service is held under
	// half of it, for BanStale.
	Bans map[string]string `json:"bans"`
	// Twins is when a query is also sent to a resolver of another
	// service: "auto" (the default) while queries are lost, and while a
	// connection begins; "off"; or "always".
	Twins string `json:"twins"`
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
	mu        sync.Mutex
	resolvers []Endpoint
	cfg       poolConfig
	pools     map[*pool]bool // the links open now
	off       map[Endpoint]bool
	// learned is the record type each resolver answered in, in links
	// that were closed.
	learned map[string]string
	// services are the services of every link it opens: their budgets
	// and bans are the carrier's, not one link's.
	services *serviceSet
	// system, if set, returns the resolvers of the network the device is
	// on: one service (ServiceOf).
	system func() []string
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
	if d.cfg.twins, err = ParseTwinsMode(opts.Twins); err != nil {
		return nil, fmt.Errorf("%w: %v", transport.ErrBadOptions, err)
	}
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
	if len(opts.Records) > 0 {
		d.cfg.records = map[string]string{}
		for r, t := range opts.Records {
			e, err := ParseResolver(r)
			if err != nil {
				return nil, fmt.Errorf("%w: records: %v", transport.ErrBadOptions, err)
			}
			switch t {
			case "txt", "aaaa", "a":
			default:
				return nil, fmt.Errorf("%w: records: %q is not txt, aaaa or a", transport.ErrBadOptions, t)
			}
			d.cfg.records[e.String()] = t
		}
	}
	if opts.TimeoutMS > 0 {
		d.cfg.timeout = time.Duration(opts.TimeoutMS) * time.Millisecond
	}
	for service, note := range opts.Bans {
		n, err := ParseBanNote(note)
		if err != nil {
			return nil, fmt.Errorf("%w: bans: %s: %v", transport.ErrBadOptions, service, err)
		}
		if d.cfg.bans == nil {
			d.cfg.bans = map[string]BanNote{}
		}
		d.cfg.bans[service] = n
	}
	d.system = env.System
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
	d.mu.Lock()
	defer d.mu.Unlock()
	cfg := d.cfg
	if d.system != nil {
		cfg.system = SystemSet(d.system())
	}
	if d.services == nil {
		d.services = newServiceSet(cfg.bans)
		if n, ok := cfg.bans[DiedNote]; ok {
			if st := d.services.total.stats(time.Now()); st.Limit < n.Rate {
				cfg.log.Info("the DNS budget of all services together starts under the rate the DNS way died at on this network",
					"died_at", math.Round(n.Rate*10)/10, "start", math.Round(st.Limit*10)/10, "when", n.At.Format(time.DateTime))
			}
		}
	}
	cfg.services = d.services
	// Each resolver starts in the type it was found to carry, in the links
	// closed and those open now, the open ones having the last word.
	records := maps.Clone(cfg.records)
	if records == nil {
		records = map[string]string{}
	}
	maps.Copy(records, d.learned)
	for p := range d.pools {
		maps.Copy(records, learnedOf(p.Stats()))
	}
	cfg.records = records
	p := newPool(d.resolvers, cfg)
	p.setOff(d.off)
	if d.pools == nil {
		d.pools = map[*pool]bool{}
	}
	d.pools[p] = true
	if d.learned == nil {
		d.learned = map[string]string{}
	}
	p.onClose = func() {
		learned := learnedOf(p.Stats())
		d.mu.Lock()
		delete(d.pools, p)
		maps.Copy(d.learned, learned)
		d.mu.Unlock()
	}
	return p, nil
}

// Add takes more resolvers, in any form ParseResolver reads, into the
// carrier and the links it has open, and returns those it did not have.
// Records, if given, names the record type some are to be asked in first
// (by resolver as Endpoint.String writes it), as the records option does.
func (d *DNS) Add(resolvers []string, records map[string]string) ([]string, error) {
	var es []Endpoint
	for _, r := range resolvers {
		e, err := ParseResolver(r)
		if err != nil {
			return nil, err
		}
		es = append(es, e)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	have := make(map[Endpoint]bool, len(d.resolvers))
	for _, e := range d.resolvers {
		have[e] = true
	}
	var added []string
	for _, e := range es {
		if !have[e] {
			have[e] = true
			d.resolvers = append(d.resolvers, e)
			added = append(added, e.String())
		}
	}
	hints := map[string]string{}
	for k, v := range records {
		e, err := ParseResolver(k)
		if err != nil {
			continue
		}
		hints[e.String()] = v
	}
	if len(hints) > 0 {
		merged := maps.Clone(d.cfg.records)
		if merged == nil {
			merged = map[string]string{}
		}
		maps.Copy(merged, hints)
		d.cfg.records = merged
	}
	for p := range d.pools {
		p.add(es, hints)
	}
	return added, nil
}

// SetOff leaves out the resolvers given, in any form ParseResolver reads,
// and no others, in the links open now and those opened later: they are
// not asked while they are left out.
func (d *DNS) SetOff(resolvers []string) error {
	off := map[Endpoint]bool{}
	for _, r := range resolvers {
		e, err := ParseResolver(r)
		if err != nil {
			return err
		}
		off[e] = true
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.off = off
	for p := range d.pools {
		p.setOff(off)
	}
	return nil
}

// Records returns the record type each resolver that answered was asked
// in, by resolver as Endpoint.String writes it, in the links open now and
// those closed, the open ones having the last word. Links whose wire does
// not let the pool choose types have none.
func (d *DNS) Records() map[string]string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := maps.Clone(d.learned)
	if out == nil {
		out = map[string]string{}
	}
	for p := range d.pools {
		maps.Copy(out, learnedOf(p.Stats()))
	}
	return out
}

// learnedOf returns the record type each resolver that answered is asked
// in.
func learnedOf(stats []ResolverStats) map[string]string {
	out := map[string]string{}
	for _, st := range stats {
		if st.Answered > 0 && st.Record != "" {
			out[st.Endpoint.String()] = st.Record
		}
	}
	return out
}

// Bans returns what was found of the services' limits, by the links it
// opened and given with the bans option: by service, the rate each banned
// the device at and when, as BanNote.String writes it.
func (d *DNS) Bans() map[string]string {
	d.mu.Lock()
	set := d.services
	all := maps.Clone(d.cfg.bans)
	d.mu.Unlock()
	now := time.Now()
	if set != nil {
		all = set.bans(now)
	}
	out := map[string]string{}
	for service, n := range all {
		if n.Rate > 0 && now.Sub(n.At) <= BanStale {
			out[service] = n.String()
		}
	}
	return out
}

// Services reports the services of the links it opened.
func (d *DNS) Services() []ServiceStats {
	d.mu.Lock()
	set := d.services
	d.mu.Unlock()
	if set == nil {
		return nil
	}
	now := time.Now()
	var out []ServiceStats
	for _, svc := range set.all() {
		out = append(out, svc.stats(now))
	}
	slices.SortFunc(out, func(a, b ServiceStats) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Stats reports the health of the resolvers of the links open now.
func (d *DNS) Stats() []ResolverStats {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []ResolverStats
	for p := range d.pools {
		out = append(out, p.Stats()...)
	}
	return out
}
