// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scan finds recursive resolvers that can carry a Novra DNS tunnel
// to a given zone. Resolvers are probed over whatever transport their
// address names: UDP, TCP, TLS or HTTPS.
//
// Each resolver gets up to four probes, stopping at the first that fails:
//
//  1. reach: an A query for a random name in the zone must come back
//     NOERROR. Only the tunnel server answers that way, so this proves the
//     resolver reaches it.
//  2. long names: the same with the longest name the tunnel will send:
//     the full 253 characters, or about half of that in stealth. Some
//     resolvers refuse long names.
//  3. tunnel: a real tunnel poll must come back with an answer in the
//     record type the tunnel will use, which proves that responses of the
//     tunnel's size and type get through.
//  4. hijacking: a name under .invalid cannot exist. Resolvers that answer it
//     with records anyway are reported, but not rejected for it.
package scan

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/phase"
)

const (
	defaultTimeout     = 4 * time.Second
	defaultConcurrency = 64
)

// Options configure a scan.
type Options struct {
	Zone    dnswire.Zone
	Profile dnswire.Profile
	// Timeout bounds each probe. Zero means four seconds.
	Timeout time.Duration
	// Concurrency is how many resolvers are probed at once. Zero means 64.
	Concurrency int
	// Fingerprint is the TLS client imitated towards TLS and HTTPS
	// resolvers; it should be the one the tunnel will use.
	Fingerprint carrier.Fingerprint
	// Stealth probes with the shorter names of a stealth tunnel, which
	// more resolvers accept.
	Stealth bool
	// Record is the type of record the tunnel's answers come in; zero
	// means TXT.
	Record dnswire.Record
	// Records, if set, are tried in order for the tunnel's answers in
	// place of Record, for a tunnel that asks each resolver in the
	// roomiest type it lets through: the result says which one did.
	Records []dnswire.Record
	// ReachOnly stops after the first probe: whether the resolver
	// reaches the tunnel's server at all.
	ReachOnly bool
	// System, if set, says which addresses are of the network's own
	// resolvers.
	System func(netip.Addr) bool
	// TLS is how TLS and HTTPS resolvers are reached, as the tunnel's
	// carrier reaches them (its ClientHello in pieces, its pins, ECH);
	// Fingerprint, if set, is the client imitated.
	TLS carrier.Options
}

// Result is what a scan learned about one resolver.
type Result struct {
	Resolver carrier.Endpoint
	// RTT is the round trip of the reach probe.
	RTT       time.Duration
	Reachable bool
	LongNames bool
	Tunnel    bool
	// Record is the type the tunnel's answers came in.
	Record dnswire.Record
	// Hijacks is true when the resolver answered a name that cannot exist
	// with records; that does not stop it from carrying the tunnel.
	Hijacks bool
	// Err explains the first probe that failed.
	Err error
}

// Usable reports whether the resolver can carry the tunnel.
func (r Result) Usable() bool { return r.Reachable && r.LongNames && r.Tunnel }

// Errors describing failed probes.
var (
	ErrUnreachable = errors.New("does not reach the tunnel server")
	ErrLongNames   = errors.New("refuses names as long as the tunnel's")
	ErrTunnel      = errors.New("does not return tunnel answers")
)

// Scan probes every resolver and calls report once per resolver, from a
// single goroutine, in completion order. It returns when all are done or
// ctx is cancelled.
func Scan(ctx context.Context, resolvers []carrier.Endpoint, opts Options, report func(Result)) {
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = defaultConcurrency
	}
	if opts.Record == 0 {
		opts.Record = dnswire.RecordTXT
	}

	jobs := make(chan carrier.Endpoint)
	results := make(chan Result)
	var wg sync.WaitGroup
	for i := 0; i < min(opts.Concurrency, len(resolvers)); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range jobs {
				res := probe(ctx, r, opts)
				select {
				case results <- res:
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, r := range resolvers {
			select {
			case jobs <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	for res := range results {
		report(res)
	}
}

// Answer asks each of resolvers for the address of name, all at once, and returns how many
// answered until ctx is done, whatever they said.
func Answer(ctx context.Context, resolvers []carrier.Endpoint, name string) int {
	var wg sync.WaitGroup
	var n atomic.Int32
	for _, r := range resolvers {
		wg.Go(func() {
			q, err := addressQuery(name)
			if err != nil {
				return
			}
			c := carrier.NewClient(r, carrier.Options{})
			defer c.Close()
			if _, _, err := c.Exchange(ctx, q); err == nil {
				n.Add(1)
			}
		})
	}
	wg.Wait()
	return int(n.Load())
}

func probe(ctx context.Context, r carrier.Endpoint, opts Options) Result {
	res := Result{Resolver: r}
	tlsOptions := opts.TLS
	if opts.Fingerprint != "" {
		tlsOptions.Fingerprint = opts.Fingerprint
	}
	client := carrier.NewClient(r, tlsOptions)
	defer client.Close()
	exchange := func(query []byte) ([]byte, time.Duration, error) {
		pctx, cancel := context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
		resp, rtt, err := client.Exchange(pctx, query)
		if err == nil {
			who := phase.Outside
			if rcode(resp) != dnsmessage.RCodeSuccess {
				who = carrier.WhoIs(r, opts.System)
			}
			phase.Heard(ctx, who)
		}
		return resp, rtt, err
	}

	// 1. Reach the tunnel server.
	q, err := addressQuery(dnswire.RandomLabel(8) + "." + opts.Zone.String() + ".")
	if err != nil {
		res.Err = err
		return res
	}
	resp, rtt, err := exchange(q)
	if err != nil || rcode(resp) != dnsmessage.RCodeSuccess {
		res.Err = fmt.Errorf("%w (%s)", ErrUnreachable, describe(resp, err))
		return res
	}
	res.Reachable, res.RTT = true, rtt
	if opts.ReachOnly {
		return res
	}

	// 2. Full-length names.
	long, err := dnswire.LongestQueryName(opts.Zone, opts.Stealth)
	if err != nil {
		res.Err = err
		return res
	}
	if q, err = addressQuery(long); err != nil {
		res.Err = err
		return res
	}
	resp, _, err = exchange(q)
	if err != nil || rcode(resp) != dnsmessage.RCodeSuccess {
		res.Err = fmt.Errorf("%w (%s)", ErrLongNames, describe(resp, err))
		return res
	}
	res.LongNames = true

	// 3. A real tunnel poll, in each type there is to try until one
	// carries it.
	records := opts.Records
	if len(records) == 0 {
		records = []dnswire.Record{opts.Record}
	}
	for _, rec := range records {
		q, err = dnswire.ProbeQuery(opts.Zone, opts.Profile, rec)
		if err != nil {
			res.Err = err
			return res
		}
		resp, _, err = exchange(q)
		if err == nil {
			err = dnswire.CheckTunnelResponse(resp, opts.Zone, rec)
		}
		if err == nil {
			res.Tunnel, res.Record, res.Err = true, rec, nil
			break
		}
		res.Err = fmt.Errorf("%w (%s: %s)", ErrTunnel, rec, describe(resp, err))
		if ctx.Err() != nil {
			return res
		}
	}
	if !res.Tunnel {
		return res
	}

	// 4. Hijacking, for information.
	q, err = addressQuery(dnswire.RandomLabel(12) + ".invalid.")
	if err == nil {
		resp, _, err = exchange(q)
		res.Hijacks = err == nil && answers(resp) > 0
	}
	return res
}

// addressQuery builds an A query with EDNS(0).
func addressQuery(name string) ([]byte, error) {
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return nil, err
	}
	var id [2]byte
	rand.Read(id[:])
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: uint16(id[0])<<8 | uint16(id[1]), RecursionDesired: true})
	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{Name: n, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
		return nil, err
	}
	if err := b.StartAdditionals(); err != nil {
		return nil, err
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(1232, dnsmessage.RCodeSuccess, false); err != nil {
		return nil, err
	}
	if err := b.OPTResource(opt, dnsmessage.OPTResource{}); err != nil {
		return nil, err
	}
	return b.Finish()
}

func rcode(resp []byte) dnsmessage.RCode {
	var p dnsmessage.Parser
	h, err := p.Start(resp)
	if err != nil {
		return dnsmessage.RCodeServerFailure
	}
	return h.RCode
}

func answers(resp []byte) int {
	var p dnsmessage.Parser
	if _, err := p.Start(resp); err != nil {
		return 0
	}
	p.SkipAllQuestions()
	all, _ := p.AllAnswers()
	return len(all)
}

func describe(resp []byte, err error) string {
	if err != nil {
		if errors.Is(err, carrier.ErrNoAnswer) || errors.Is(err, context.DeadlineExceeded) {
			return "no answer"
		}
		return err.Error()
	}
	return strings.TrimPrefix(rcode(resp).String(), "RCode")
}
