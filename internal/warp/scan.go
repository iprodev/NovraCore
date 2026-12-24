// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"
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
func ParseEndpoints(r io.Reader, ports []int) ([]netip.AddrPort, error) {
	var out []netip.AddrPort
	seen := make(map[netip.AddrPort]bool)
	add := func(ip netip.Addr, ports ...int) error {
		for _, port := range ports {
			e := netip.AddrPortFrom(ip.Unmap(), uint16(port))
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
				err = add(ap.Addr(), int(ap.Port()))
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
