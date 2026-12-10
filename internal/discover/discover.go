// SPDX-License-Identifier: AGPL-3.0-or-later

// Package discover finds resolvers that carry a chain's DNS tunnel from
// where the device is: among the network's own resolvers and the lists
// that come with Novra (lists/), by scanning them as novra scan does
// (internal/scan). It is what the engine does when none of a chain's own
// resolvers reaches the tunnel's server, and what scan.start asks for.
package discover

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/scan"
)

// The lists candidates come from (config.DiscoveryLists).
const (
	// ListSystem is the resolvers of the network the device is on.
	ListSystem = "system"
	// ListIran is public resolvers inside Iran (lists/iran.txt).
	ListIran = "iran"
	// ListGlobal is public resolvers of the large operators
	// (lists/global.txt).
	ListGlobal = "global"
)

//go:embed lists/*.txt
var lists embed.FS

// ErrNoTunnel is what TunnelOf says of a chain that does not run over DNS.
var ErrNoTunnel = errors.New("discover: the chain has no DNS tunnel")

// Tunnel is what a search needs to know of a chain that runs over DNS.
type Tunnel struct {
	Zone        dnswire.Zone
	Wire        dnswire.Profile
	Stealth     bool
	Record      dnswire.Record
	Fingerprint carrier.Fingerprint
	// Resolvers are the chain's own.
	Resolvers []string
	// TLS is how the chain's carrier reaches TLS and HTTPS resolvers.
	TLS carrier.Options
}

// wireOptions are the options of a DNS wire stage that matter to a search.
type wireOptions struct {
	Zone    string `json:"zone"`
	Profile string `json:"profile"`
	Stealth bool   `json:"stealth"`
	Record  string `json:"record"`
}

// carrierOptions are those of a DNS carrier.
type carrierOptions struct {
	Resolvers   []string `json:"resolvers"`
	Fingerprint string   `json:"fingerprint"`
}

// TunnelOf returns the tunnel of a chain whose carrier is DNS and whose
// wire is the DNS wire, or ErrNoTunnel.
func TunnelOf(c config.Chain) (Tunnel, error) {
	if c.Carrier.Type != carrier.DNSName || c.Wire == nil || c.Wire.Type != dnswire.StageName {
		return Tunnel{}, ErrNoTunnel
	}
	var w wireOptions
	if err := json.Unmarshal(orEmpty(c.Wire.Options), &w); err != nil {
		return Tunnel{}, fmt.Errorf("discover: the wire: %w", err)
	}
	var co carrierOptions
	if err := json.Unmarshal(orEmpty(c.Carrier.Options), &co); err != nil {
		return Tunnel{}, fmt.Errorf("discover: the carrier: %w", err)
	}
	zone, err := dnswire.ParseZone(w.Zone)
	if err != nil {
		return Tunnel{}, err
	}
	wire, err := dnswire.ProfileByName(w.Profile)
	if err != nil {
		return Tunnel{}, err
	}
	record, err := dnswire.RecordByName(w.Record)
	if err != nil {
		return Tunnel{}, err
	}
	fingerprint, err := carrier.ParseFingerprint(co.Fingerprint)
	if err != nil {
		return Tunnel{}, err
	}
	tlsOptions, err := carrier.TLSOptions(c.Carrier.Options)
	if err != nil {
		return Tunnel{}, fmt.Errorf("discover: the carrier: %w", err)
	}
	return Tunnel{Zone: zone, Wire: wire, Stealth: w.Stealth, Record: record, Fingerprint: fingerprint, Resolvers: co.Resolvers, TLS: tlsOptions}, nil
}

func orEmpty(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}

// WithResolvers returns the chain with its DNS carrier's resolvers
// replaced; its other options are kept as they are.
func WithResolvers(c config.Chain, resolvers []string) (config.Chain, error) {
	list, err := json.Marshal(resolvers)
	if err != nil {
		return c, err
	}
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(orEmpty(c.Carrier.Options), &fields); err != nil {
		return c, err
	}
	fields["resolvers"] = list
	raw, err := json.Marshal(fields)
	if err != nil {
		return c, err
	}
	c.Carrier = config.Stage{Type: c.Carrier.Type, Options: raw}
	return c, nil
}

// Merge returns first and then rest, each resolver once, in order: two
// ways of writing one resolver ("192.0.2.1" and "192.0.2.1:53") are one.
func Merge(first, rest []string) []string {
	out := make([]string, 0, len(first)+len(rest))
	seen := map[carrier.Endpoint]bool{}
	written := map[string]bool{}
	for _, list := range [][]string{first, rest} {
		for _, r := range list {
			if e, err := carrier.ParseResolver(r); err == nil {
				if seen[e] {
					continue
				}
				seen[e] = true
			} else if written[r] {
				continue
			}
			written[r] = true
			out = append(out, r)
		}
	}
	return out
}

// ListOwn names, for Candidates, the resolvers given to it as own: a
// chain's own.
const ListOwn = "own"

// Candidates returns the resolvers of the named lists, in order, each once,
// without those in skip. system gives the network's own resolvers, as
// host:port; own are what ListOwn stands for.
func Candidates(names []string, system func() []string, skip []string, own ...string) ([]carrier.Endpoint, error) {
	skipped := map[carrier.Endpoint]bool{}
	for _, s := range skip {
		if e, err := carrier.ParseResolver(s); err == nil {
			skipped[e] = true
		}
	}
	var out []carrier.Endpoint
	add := func(es []carrier.Endpoint) {
		for _, e := range es {
			if !skipped[e] {
				skipped[e] = true
				out = append(out, e)
			}
		}
	}
	for _, name := range names {
		switch name {
		case ListOwn:
			var es []carrier.Endpoint
			for _, s := range own {
				if e, err := carrier.ParseResolver(s); err == nil {
					es = append(es, e)
				}
			}
			add(es)
		case ListSystem:
			if system == nil {
				continue
			}
			var es []carrier.Endpoint
			for _, s := range system() {
				if e, err := carrier.ParseResolver(s); err == nil {
					es = append(es, e)
				}
			}
			add(es)
		case ListIran, ListGlobal:
			raw, err := lists.ReadFile("lists/" + name + ".txt")
			if err != nil {
				return nil, err
			}
			es, err := scan.ParseTargets(bytes.NewReader(raw), scan.DefaultLimit)
			if err != nil {
				return nil, fmt.Errorf("discover: the list %s: %w", name, err)
			}
			add(es)
		default:
			return nil, fmt.Errorf("discover: there is no list %q", name)
		}
	}
	return out, nil
}

// Options shape a search.
type Options struct {
	// Want is how many resolvers are enough; the search stops when it has
	// them. Zero means 4.
	Want int
	// Timeout bounds each probe; zero means 4 seconds, which a server that
	// holds a poll for a second and a slow resolver need.
	Timeout time.Duration
	// Concurrency is how many candidates are probed at once; zero means 32.
	Concurrency int
	// Progress, if set, is told of each candidate as it is done: how many
	// are done, of how many, and what was found so far.
	Progress func(done, total int, found []scan.Result)
}

// Find scans candidates for resolvers that carry t, and returns those it
// found, fastest first, once it has Want of them, has tried every one, or
// ctx is done.
func Find(ctx context.Context, t Tunnel, candidates []carrier.Endpoint, o Options) []scan.Result {
	if o.Want <= 0 {
		o.Want = 4
	}
	if o.Timeout <= 0 {
		o.Timeout = 4 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 32
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	var found []scan.Result
	done := 0
	scan.Scan(ctx, candidates, t.scanOptions(o.Timeout, o.Concurrency, false), func(r scan.Result) {
		done++
		if r.Usable() && len(found) < o.Want {
			found = append(found, r)
		}
		if o.Progress != nil {
			o.Progress(done, len(candidates), slices.Clone(found))
		}
		if len(found) >= o.Want {
			stop()
		}
	})
	sort.SliceStable(found, func(i, j int) bool { return found[i].RTT < found[j].RTT })
	return found
}

// Reaches reports whether any of resolvers reaches the tunnel's server, by
// the first probe of a scan alone: a quick look at whether a chain's own
// resolvers are what keeps it from connecting. It returns as soon as one
// does.
func Reaches(ctx context.Context, t Tunnel, resolvers []string, timeout time.Duration) bool {
	var es []carrier.Endpoint
	for _, r := range resolvers {
		if e, err := carrier.ParseResolver(r); err == nil {
			es = append(es, e)
		}
	}
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	reached := false
	scan.Scan(ctx, es, t.scanOptions(timeout, len(es), true), func(r scan.Result) {
		if r.Reachable {
			reached = true
			stop()
		}
	})
	return reached
}

func (t Tunnel) scanOptions(timeout time.Duration, concurrency int, reachOnly bool) scan.Options {
	return scan.Options{
		Zone: t.Zone, Profile: t.Wire, Stealth: t.Stealth, Record: t.Record, Fingerprint: t.Fingerprint,
		Timeout: timeout, Concurrency: concurrency, ReachOnly: reachOnly, TLS: t.TLS,
	}
}

// Strings returns the resolvers of results as a chain writes them.
func Strings(results []scan.Result) []string {
	out := make([]string, len(results))
	for i, r := range results {
		out[i] = r.Resolver.String()
	}
	return out
}
