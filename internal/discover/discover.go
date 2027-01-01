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
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/resolverlists"
	"github.com/iprodev/novracore/internal/scan"
)

// The lists candidates come from (config.DiscoveryLists).
const (
	// ListSystem is the resolvers of the network the device is on.
	ListSystem = "system"
	// ListIran is public resolvers inside Iran (resolverlists).
	ListIran = "iran"
	// ListGlobal is public resolvers of the large operators
	// (resolverlists).
	ListGlobal = "global"
)

// ErrNoTunnel is what TunnelOf says of a chain that does not run over DNS.
var ErrNoTunnel = errors.New("discover: the chain has no DNS tunnel")

// Tunnel is what a search needs to know of a chain that runs over DNS.
type Tunnel struct {
	Zone    dnswire.Zone
	Wire    dnswire.Profile
	Stealth bool
	Record  dnswire.Record
	// Auto is that each resolver is asked in the roomiest record type
	// it lets through; Record is then TXT.
	Auto        bool
	Fingerprint carrier.Fingerprint
	// Resolvers are the chain's own.
	Resolvers []string
	// TLS is how the chain's carrier reaches TLS and HTTPS resolvers.
	TLS carrier.Options
	// System, if set, says which addresses are of the network's own
	// resolvers.
	System func(netip.Addr) bool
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
	auto := w.Record == config.RecordAuto
	record := dnswire.RecordTXT
	if !auto {
		if record, err = dnswire.RecordByName(w.Record); err != nil {
			return Tunnel{}, err
		}
	}
	fingerprint, err := carrier.ParseFingerprint(co.Fingerprint)
	if err != nil {
		return Tunnel{}, err
	}
	tlsOptions, err := carrier.TLSOptions(c.Carrier.Options)
	if err != nil {
		return Tunnel{}, fmt.Errorf("discover: the carrier: %w", err)
	}
	return Tunnel{Zone: zone, Wire: wire, Stealth: w.Stealth, Record: record, Auto: auto, Fingerprint: fingerprint, Resolvers: co.Resolvers, TLS: tlsOptions}, nil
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

// WithRecord returns the chain with the record type its DNS wire's answers
// come in set: "auto", "txt", "aaaa" or "a".
func WithRecord(c config.Chain, record string) (config.Chain, error) {
	if c.Wire == nil {
		return c, ErrNoTunnel
	}
	wire, err := withOption(*c.Wire, "record", record)
	if err != nil {
		return c, err
	}
	c.Wire = &wire
	return c, nil
}

// WithRecordHints returns the chain with the record type each resolver is
// to be asked in first (by resolver, as Strings writes them) given to its
// DNS carrier; none takes them away.
func WithRecordHints(c config.Chain, hints map[string]string) (config.Chain, error) {
	var value any
	if len(hints) > 0 {
		value = hints
	}
	carrierStage, err := withOption(c.Carrier, "records", value)
	if err != nil {
		return c, err
	}
	c.Carrier = carrierStage
	return c, nil
}

// WithBans returns the chain with what was found of its resolvers'
// services' limits on a network (by service, as carrier.BanNote.String
// writes them) given to its DNS carrier; none takes them away.
func WithBans(c config.Chain, bans map[string]string) (config.Chain, error) {
	var value any
	if len(bans) > 0 {
		value = bans
	}
	carrierStage, err := withOption(c.Carrier, "bans", value)
	if err != nil {
		return c, err
	}
	c.Carrier = carrierStage
	return c, nil
}

// withOption returns the stage with one option set, or taken away when
// value is nil; its other options are kept as they are.
func withOption(st config.Stage, key string, value any) (config.Stage, error) {
	fields := map[string]json.RawMessage{}
	if err := json.Unmarshal(orEmpty(st.Options), &fields); err != nil {
		return st, err
	}
	if value == nil {
		delete(fields, key)
	} else {
		raw, err := json.Marshal(value)
		if err != nil {
			return st, err
		}
		fields[key] = raw
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return st, err
	}
	return config.Stage{Type: st.Type, Options: raw}, nil
}

// Without returns resolvers without those in off; two ways of writing one
// resolver are one.
func Without(resolvers, off []string) []string {
	if len(off) == 0 {
		return resolvers
	}
	out := Merge(off, resolvers)[len(Merge(off, nil)):]
	return slices.Clip(out)
}

// RecordHints returns the record type each resolver of results carried the
// tunnel in, by resolver as Strings writes them.
func RecordHints(results []scan.Result) map[string]string {
	hints := map[string]string{}
	for _, r := range results {
		if r.Usable() && r.Record != 0 {
			hints[r.Resolver.String()] = r.Record.String()
		}
	}
	return hints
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
			raw, err := resolverlists.Read(name)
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
	// Want is how many services (carrier.ServiceOf: Google, at any of
	// its addresses and in any form, is one) are enough; the search stops
	// when it has resolvers of that many. Zero means 4.
	Want int
	// PerService is how many resolvers of one service are kept, the
	// fastest; zero means 2.
	PerService int
	// System says which addresses are of the network's own resolvers,
	// one service, for carrier.ServiceOf.
	System func(netip.Addr) bool
	// Timeout bounds each probe; zero means 4 seconds, which a server that
	// holds a poll for a second and a slow resolver need.
	Timeout time.Duration
	// Concurrency is how many candidates are probed at once; zero means 32.
	Concurrency int
	// Progress, if set, is told of each candidate as it is done: how many
	// are done, of how many, and what was found so far.
	Progress func(done, total int, found []scan.Result)
	// Tried, if set, is told of each candidate probed.
	Tried func(carrier.Endpoint)
	// Settle, if set, keeps the search going this long once it has Want
	// services, for up to twice as many: what answers faster among
	// them goes first.
	Settle time.Duration
}

// Find scans candidates for resolvers that carry t, and returns those it
// found, fastest first, at most PerService of a service, once it has
// resolvers of Want services, has tried every one, or ctx is done. The
// candidates are probed a service at a time, in turn: the first address of
// each, then the second, so that no service is asked much at once.
func Find(ctx context.Context, t Tunnel, candidates []carrier.Endpoint, o Options) []scan.Result {
	if o.Want <= 0 {
		o.Want = 4
	}
	if o.PerService <= 0 {
		o.PerService = 2
	}
	if o.Timeout <= 0 {
		o.Timeout = 4 * time.Second
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 32
	}
	candidates = Interleave(candidates, o.System)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	most := o.Want
	if o.Settle > 0 {
		most = 2 * o.Want
	}
	var found []scan.Result
	services := map[string]int{}
	var settling *time.Timer
	done := 0
	scan.Scan(ctx, candidates, t.scanOptions(o.Timeout, o.Concurrency, false), func(r scan.Result) {
		done++
		if o.Tried != nil {
			o.Tried(r.Resolver)
		}
		if r.Usable() {
			svc := carrier.ServiceOf(r.Resolver, o.System)
			if n, have := services[svc]; have || len(services) < most {
				services[svc] = n + 1
				found = append(found, r)
			}
		}
		if o.Progress != nil {
			o.Progress(done, len(candidates), slices.Clone(found))
		}
		switch {
		case len(services) >= most:
			stop()
		case len(services) >= o.Want && settling == nil:
			settling = time.AfterFunc(o.Settle, stop)
		}
	})
	if settling != nil {
		settling.Stop()
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].RTT < found[j].RTT })
	kept := map[string]int{}
	return slices.DeleteFunc(found, func(r scan.Result) bool {
		svc := carrier.ServiceOf(r.Resolver, o.System)
		kept[svc]++
		return kept[svc] > o.PerService
	})
}

// Interleave orders candidates a service at a time, in turn: the first of
// each service, in the order they come, then the second of each, and so
// on.
func Interleave(candidates []carrier.Endpoint, system func(netip.Addr) bool) []carrier.Endpoint {
	var order []string
	by := map[string][]carrier.Endpoint{}
	for _, e := range candidates {
		svc := carrier.ServiceOf(e, system)
		if _, ok := by[svc]; !ok {
			order = append(order, svc)
		}
		by[svc] = append(by[svc], e)
	}
	out := make([]carrier.Endpoint, 0, len(candidates))
	for round := 0; len(out) < len(candidates); round++ {
		for _, svc := range order {
			if round < len(by[svc]) {
				out = append(out, by[svc][round])
			}
		}
	}
	return out
}

// TopServices returns, of results, fastest first, those of the first want
// services.
func TopServices(results []scan.Result, want int, system func(netip.Addr) bool) []scan.Result {
	sorted := slices.Clone(results)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].RTT < sorted[j].RTT })
	kept := map[string]bool{}
	return slices.DeleteFunc(sorted, func(r scan.Result) bool {
		svc := carrier.ServiceOf(r.Resolver, system)
		if kept[svc] {
			return false
		}
		if len(kept) >= want {
			return true
		}
		kept[svc] = true
		return false
	})
}

// Services counts the services of resolvers.
func Services(results []scan.Result, system func(netip.Addr) bool) int {
	seen := map[string]bool{}
	for _, r := range results {
		seen[carrier.ServiceOf(r.Resolver, system)] = true
	}
	return len(seen)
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
	o := scan.Options{
		Zone: t.Zone, Profile: t.Wire, Stealth: t.Stealth, Record: t.Record, Fingerprint: t.Fingerprint,
		Timeout: timeout, Concurrency: concurrency, ReachOnly: reachOnly, TLS: t.TLS, System: t.System,
	}
	if t.Auto {
		o.Records = dnswire.Records
	}
	return o
}

// Strings returns the resolvers of results as a chain writes them.
func Strings(results []scan.Result) []string {
	out := make([]string, len(results))
	for i, r := range results {
		out[i] = r.Resolver.String()
	}
	return out
}
