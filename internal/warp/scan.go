// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Where WARP takes WireGuard, by Cloudflare's own firewall documentation:
// the range of the consumer service and that of Zero Trust, on the default
// port and the three fallback ports.
var (
	endpointRanges = []netip.Prefix{
		netip.MustParsePrefix("162.159.192.0/24"),
		netip.MustParsePrefix("162.159.193.0/24"),
	}
	// EndpointPorts are the UDP ports WARP's WireGuard endpoints listen
	// on.
	EndpointPorts = []uint16{DefaultPort, 500, 1701, 4500}
)

// Where WARP takes MASQUE. The API sends consumer devices to
// 162.159.198.1, and clients that are told nothing go there or to its
// neighbour; Cloudflare's firewall documentation names 162.159.197.0/24,
// for Zero Trust, and the ports. Whether the whole of either range answers
// a consumer device is not known.
var (
	masqueHosts = []netip.Addr{
		netip.AddrFrom4([4]byte{162, 159, 198, 1}),
		netip.AddrFrom4([4]byte{162, 159, 198, 2}),
	}
	masqueRanges = []netip.Prefix{
		netip.MustParsePrefix("162.159.198.0/24"),
		netip.MustParsePrefix("162.159.197.0/24"),
	}
	// MASQUEPorts are the UDP ports WARP's MASQUE endpoints listen on.
	MASQUEPorts = []uint16{MASQUEPort, 500, 1701, 4500, 4443, 8443, 8095}
)

const (
	defaultScanTimeout = 2 * time.Second
	// probeInterval is the time between the starts of two probes. A
	// WireGuard responder ignores handshakes from one peer that follow
	// each other within 20 ms, and WARP's endpoints may well share what
	// they remember of a device, so probes sent in a burst would mostly
	// look dead.
	probeInterval = ProbeInterval
	// maxEndpoints bounds how many endpoints one list may expand to.
	maxEndpoints = 1 << 16
)

// ErrTooMany is returned when a list of endpoints expands to more than can
// reasonably be probed.
var ErrTooMany = errors.New("warp: too many endpoints")

// ParseEndpoints reads endpoints to probe, any number per line, separated
// by spaces or commas: "IP:port"; a bare IP, meaning that address on every
// one of ports; or a CIDR range, meaning every address in it on those
// ports. "#" at the start of a word starts a comment. Duplicates are
// dropped.
func ParseEndpoints(r io.Reader, ports []uint16) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]bool)
	add := func(ip netip.Addr, ports ...uint16) error {
		for _, port := range ports {
			e := netip.AddrPortFrom(ip.Unmap(), port)
			if seen[e] {
				continue
			}
			if len(out) >= maxEndpoints {
				return fmt.Errorf("%w: more than %d", ErrTooMany, maxEndpoints)
			}
			seen[e] = true
			out = append(out, e)
		}
		return nil
	}
	sc := bufio.NewScanner(r)
	for line := 1; sc.Scan(); line++ {
		for _, tok := range strings.FieldsFunc(sc.Text(), func(r rune) bool { return r == ' ' || r == '\t' || r == ',' }) {
			if strings.HasPrefix(tok, "#") {
				break
			}
			var err error
			if ap, e := netip.ParseAddrPort(tok); e == nil && ap.Port() != 0 {
				err = add(ap.Addr(), ap.Port())
			} else if ip, e := netip.ParseAddr(tok); e == nil {
				err = add(ip, ports...)
			} else if prefix, e := netip.ParsePrefix(tok); e == nil {
				if prefix.Addr().BitLen()-prefix.Bits() > 16 {
					return nil, fmt.Errorf("%w: line %d: %s is larger than a /16", ErrTooMany, line, tok)
				}
				for ip := prefix.Masked().Addr(); prefix.Contains(ip) && err == nil; ip = ip.Next() {
					err = add(ip, ports...)
				}
			} else {
				err = fmt.Errorf("warp: line %d: %q is not an address, an address with a port, or a range", line, tok)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	return out, sc.Err()
}

// Candidates returns up to n WireGuard endpoints to try, chosen at random
// from the documented ranges and ports; all of them if n is zero or
// negative.
func Candidates(n int) []netip.AddrPort {
	return sample(n, nil, endpointRanges, EndpointPorts)
}

// MASQUECandidates returns up to n MASQUE endpoints to try: first the
// addresses clients are known to be sent to, on every port, which is what
// helps where only the usual port is blocked; then others chosen at random
// from the ranges. All of them if n is zero or negative.
func MASQUECandidates(n int) []netip.AddrPort {
	return sample(n, masqueHosts, masqueRanges, MASQUEPorts)
}

// masqueH2Ranges are where MASQUE over HTTP/2 is said to be served: the
// range of the two hosts, and 162.159.199.0/24, which a third-party
// scanner names for it. Whether every address of them takes a consumer
// device is not known.
var masqueH2Ranges = []netip.Prefix{
	netip.MustParsePrefix("162.159.198.0/24"),
	netip.MustParsePrefix("162.159.199.0/24"),
}

// MASQUEH2Candidates returns up to n endpoints for MASQUE over HTTP/2, on
// TCP port 443: the two hosts first, then a sample of the ranges.
func MASQUEH2Candidates(n int) []netip.AddrPort {
	return sample(n, masqueHosts, masqueH2Ranges, []uint16{MASQUEPort})
}

// sample returns up to n endpoints: the hosts on every port, in order, and
// then the rest of the ranges on those ports, shuffled.
func sample(n int, hosts []netip.Addr, ranges []netip.Prefix, ports []uint16) []netip.AddrPort {
	var first, rest []netip.AddrPort
	known := make(map[netip.Addr]bool)
	for _, port := range ports {
		for _, host := range hosts {
			known[host] = true
			first = append(first, netip.AddrPortFrom(host, port))
		}
	}
	for _, prefix := range ranges {
		// Skip the network and broadcast addresses.
		for ip, i := prefix.Addr().Next(), 1; i < 255; ip, i = ip.Next(), i+1 {
			if known[ip] {
				continue
			}
			for _, port := range ports {
				rest = append(rest, netip.AddrPortFrom(ip, port))
			}
		}
	}
	rand.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
	all := append(first, rest...)
	if n > 0 && n < len(all) {
		all = all[:n]
	}
	return all
}

// ScanResult is what a scan learned about one endpoint.
type ScanResult struct {
	Endpoint netip.AddrPort
	// RTT is how long the handshake took, if Err is nil.
	RTT time.Duration
	Err error
}

// EndpointProber tells whether an endpoint answers, and how fast: Prober
// for WireGuard, and for MASQUE the prober of the masque package.
type EndpointProber interface {
	Probe(ctx context.Context, endpoint netip.AddrPort) (time.Duration, error)
}

// ProbeInterval is the time between the starts of two probes of one
// device: more than the grain of a handshake's time, so that each is newer
// than the last, which a responder insists on.
const ProbeInterval = 30 * time.Millisecond

// Scan probes the endpoints one after another, probeInterval apart, each
// with timeout to answer (two seconds if zero), and calls report once for
// each, from a single goroutine, in completion order. It returns when all
// are done or ctx is cancelled.
func Scan(ctx context.Context, endpoints []netip.AddrPort, p EndpointProber, timeout time.Duration, report func(ScanResult)) {
	if timeout <= 0 {
		timeout = defaultScanTimeout
	}
	results := make(chan ScanResult)
	var wg sync.WaitGroup
	go func() {
		defer close(results)
		defer wg.Wait()
		pace := time.NewTicker(probeInterval)
		defer pace.Stop()
		for _, e := range endpoints {
			wg.Add(1)
			go func() {
				defer wg.Done()
				pctx, cancel := context.WithTimeout(ctx, timeout)
				rtt, err := p.Probe(pctx, e)
				cancel()
				select {
				case results <- ScanResult{Endpoint: e, RTT: rtt, Err: err}:
				case <-ctx.Done():
				}
			}()
			select {
			case <-pace.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	for r := range results {
		report(r)
	}
}
