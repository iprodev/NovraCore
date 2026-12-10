// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/iprodev/novracore/cli"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/scan"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/tlsfrag"
)

// systemResolvers returns the resolvers of the network the device is on;
// tests replace it.
var systemResolvers = hostdns.Upstreams

// scanCmd probes resolvers for a tunnel zone, from a file or the lists
// Novra comes with, and can write the best of them into a link.
func scanCmd(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	linkArg := fs.String("link", "", "")
	zoneArg := fs.String("zone", "", "")
	protocol := fs.String("protocol", session.ProtocolNovra, "")
	concurrency := fs.Int("c", 64, "")
	timeout := fs.Duration("timeout", 4*time.Second, "")
	fingerprintArg := fs.String("fingerprint", "", "")
	stealthArg := fs.Bool("stealth", false, "")
	recordArg := fs.String("record", "", "")
	all := fs.Bool("all", false, "")
	top := fs.Int("top", 0, "")
	listsArg := fs.String("lists", "", "")
	if err := cli.Parse(fs, args, 0, 1, "the file of resolvers"); err != nil {
		return err
	}
	if *top < 0 {
		return cli.Bad("-top: want 0 or more")
	}
	var lists []string
	for _, name := range strings.Split(*listsArg, ",") {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if !slices.Contains(config.DiscoveryLists, name) {
			return cli.Bad("-lists: there is no list %q; there are %s", name, strings.Join(config.DiscoveryLists, ", "))
		}
		lists = append(lists, name)
	}
	if fs.NArg() == 0 && len(lists) == 0 {
		return cli.Bad("the file of resolvers is missing")
	}

	var (
		profile     config.Profile
		zone        dnswire.Zone
		wire        dnswire.Profile
		tlsOptions  = carrier.Options{Fragment: &tlsfrag.Default}
		fingerprint = *fingerprintArg
		stealth     = *stealthArg
		record      = *recordArg
		err         error
	)
	switch {
	case *linkArg != "" && *zoneArg != "":
		return fmt.Errorf("%w: give -link or -zone, not both", errUsage)
	case *linkArg != "":
		if profile, err = config.DecodeLink(*linkArg); err != nil {
			return err
		}
		var link wireOptions
		if zone, wire, link, err = dnsWireOf(profile); err != nil {
			return err
		}
		stealth = stealth || link.Stealth
		if record == "" {
			record = link.Record
		}
		if fingerprint == "" {
			// Probe the way the tunnel will connect.
			fingerprint = carrierFingerprintOf(profile)
		}
		if tlsOptions, err = carrierTLSOf(profile); err != nil {
			return err
		}
	case *zoneArg != "":
		if *top > 0 {
			return fmt.Errorf("%w: -top needs -link to know what to write", errUsage)
		}
		if zone, err = dnswire.ParseZone(*zoneArg); err != nil {
			return err
		}
		if wire, err = wireForProtocol(*protocol); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: give -link or -zone", errUsage)
	}

	tlsFingerprint, err := carrier.ParseFingerprint(fingerprint)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}
	answers, err := dnswire.RecordByName(record)
	if err != nil {
		return fmt.Errorf("%w: %v", errUsage, err)
	}

	var targets []carrier.Endpoint
	if fs.NArg() > 0 {
		raw, err := readInput(fs.Arg(0), stdin)
		if err != nil {
			return err
		}
		if targets, err = scan.ParseTargets(bytes.NewReader(raw), scan.DefaultLimit); err != nil {
			return err
		}
	}
	if len(lists) > 0 {
		// Those of the lists that Novra comes with, after the file's.
		var skip []string
		for _, t := range targets {
			skip = append(skip, t.String())
		}
		listed, err := discover.Candidates(lists, systemResolvers, skip)
		if err != nil {
			return err
		}
		targets = append(targets, listed...)
	}
	if len(targets) == 0 {
		return errors.New("no resolvers to scan")
	}
	fmt.Fprintf(stderr, "scanning %d resolvers for %s\n", len(targets), zone)
	width := 0
	for _, target := range targets {
		width = max(width, len(target.String()))
	}

	var usable []scan.Result
	scan.Scan(ctx, targets, scan.Options{Zone: zone, Profile: wire, Timeout: *timeout, Concurrency: *concurrency, Fingerprint: tlsFingerprint, Stealth: stealth, Record: answers, TLS: tlsOptions},
		func(r scan.Result) {
			switch {
			case r.Usable():
				usable = append(usable, r)
				note := ""
				if r.Hijacks {
					note = "  (answers names that do not exist)"
				}
				fmt.Fprintf(stdout, "ok    %-*s %6dms%s\n", width, r.Resolver, r.RTT.Milliseconds(), note)
			case *all:
				fmt.Fprintf(stdout, "fail  %-*s %v\n", width, r.Resolver, r.Err)
			}
		})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	fmt.Fprintf(stderr, "%d of %d resolvers can carry the tunnel\n", len(usable), len(targets))

	if *top == 0 {
		return nil
	}
	if len(usable) == 0 {
		return errors.New("no usable resolvers; the link is unchanged")
	}
	sort.Slice(usable, func(i, j int) bool { return usable[i].RTT < usable[j].RTT })
	var best []string
	for _, r := range usable[:min(*top, len(usable))] {
		best = append(best, r.Resolver.String())
	}
	if profile, err = withResolvers(profile, best); err != nil {
		return err
	}
	link, err := config.EncodeLink(profile)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, link)
	return err
}

// wireOptions are the options of a DNS wire stage that matter to a scan.
type wireOptions struct {
	Zone    string `json:"zone"`
	Profile string `json:"profile"`
	Stealth bool   `json:"stealth"`
	Record  string `json:"record"`
}

// dnsWireOf returns the zone, the wire profile and the options of the first
// chain that runs over DNS.
func dnsWireOf(p config.Profile) (dnswire.Zone, dnswire.Profile, wireOptions, error) {
	for _, c := range p.Chains {
		if c.Wire == nil || c.Wire.Type != dnswire.StageName {
			continue
		}
		var opts wireOptions
		if err := json.Unmarshal(c.Wire.Options, &opts); err != nil {
			return dnswire.Zone{}, nil, opts, err
		}
		zone, err := dnswire.ParseZone(opts.Zone)
		if err != nil {
			return dnswire.Zone{}, nil, opts, err
		}
		wire, err := dnswire.ProfileByName(opts.Profile)
		return zone, wire, opts, err
	}
	return dnswire.Zone{}, nil, wireOptions{}, errors.New("the link has no DNS tunnel to scan for")
}

// carrierFingerprintOf returns the TLS fingerprint set on the first DNS
// carrier of p, or "" if none is.
func carrierFingerprintOf(p config.Profile) string {
	for _, c := range p.Chains {
		if c.Carrier.Type != carrier.DNSName {
			continue
		}
		var opts struct {
			Fingerprint string `json:"fingerprint"`
		}
		if json.Unmarshal(c.Carrier.Options, &opts) == nil {
			return opts.Fingerprint
		}
	}
	return ""
}

// carrierTLSOf returns how the first DNS carrier of p reaches TLS and
// HTTPS resolvers: its ClientHello in pieces, its pins and ECH.
func carrierTLSOf(p config.Profile) (carrier.Options, error) {
	for _, c := range p.Chains {
		if c.Carrier.Type == carrier.DNSName {
			return carrier.TLSOptions(c.Carrier.Options)
		}
	}
	return carrier.Options{Fragment: &tlsfrag.Default}, nil
}

func wireForProtocol(protocol string) (dnswire.Profile, error) {
	switch protocol {
	case session.ProtocolNovra:
		return dnswire.Native, nil
	case session.ProtocolDnstt:
		return dnswire.Compat, nil
	}
	return nil, fmt.Errorf("%w: unknown protocol %q", errUsage, protocol)
}

// withResolvers sets the resolvers of every DNS carrier in p.
func withResolvers(p config.Profile, resolvers []string) (config.Profile, error) {
	list, err := json.Marshal(resolvers)
	if err != nil {
		return p, err
	}
	chains := append([]config.Chain(nil), p.Chains...)
	for i, c := range chains {
		if c.Carrier.Type != carrier.DNSName {
			continue
		}
		fields := map[string]json.RawMessage{}
		if len(c.Carrier.Options) > 0 {
			if err := json.Unmarshal(c.Carrier.Options, &fields); err != nil {
				return p, err
			}
		}
		fields["resolvers"] = list
		raw, err := json.Marshal(fields)
		if err != nil {
			return p, err
		}
		chains[i].Carrier = config.Stage{Type: c.Carrier.Type, Options: raw}
	}
	p.Chains = chains
	return p, nil
}
