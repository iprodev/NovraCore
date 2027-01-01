// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// CDNScanUpdate tells how a search for addresses of a CDN, asked for with
// ScanCDN, goes.
type CDNScanUpdate struct {
	// Profile and Chain are the way searched for.
	Profile string `json:"profile"`
	Chain   int    `json:"chain"`
	// State is "searching" (the CDN's addresses are tried), "checking"
	// (the way is carried through the best of them), then "done",
	// "cancelled" or "failed".
	State string `json:"state"`
	// Done of Total have been tried, in the state there is.
	Done  int `json:"done"`
	Total int `json:"total"`
	// Found are the addresses the CDN answered at for the way's name,
	// the soonest first; once checked, those that carried the way.
	Found []FoundAddress `json:"found"`
	Error string         `json:"error,omitempty"`
}

// FoundAddress is an address of a CDN a search found.
type FoundAddress struct {
	Address string `json:"address"`
	// RTTMS is how long the handshake with the CDN took there.
	RTTMS int64 `json:"rtt_ms"`
	// Works is set for an address the way was carried through.
	Works bool `json:"works,omitempty"`
}

// CDNScanOptions say what to search.
type CDNScanOptions struct {
	// Chain is the index of the way through a CDN to search for; -1 means
	// the profile's first.
	Chain int
	// Ranges are where to search, as prefixes (CIDR); Cloudflare's if
	// empty, with a share of the tries in each of cleanRanges.
	Ranges []string
	// Tries is how many addresses are tried: 400 if 0, at most
	// MaxCDNTries. Each is in another /24 where there are enough, and
	// where there are not there are more in each.
	Tries int
	// Want is how many of the soonest are checked whole: 8 if 0.
	Want int
	// URL is the page asked for through the way to check it whole:
	// DefaultPingURL if empty.
	URL string
	// Done, if set, is called with the addresses that carried the way,
	// the soonest first, once the search is over and found some, before
	// the last update is published.
	Done func(chain int, found []string)
}

// MaxCDNTries is the most addresses one search tries.
const MaxCDNTries = 4096

// CloudflareRanges are Cloudflare's IPv4 addresses, as it publishes them
// (cloudflare.com/ips-v4).
var CloudflareRanges = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
}

// cleanRanges are searched for certain by a search that is not told where to: each has one in
// cleanShare of the tries, and the rest are anywhere in CloudflareRanges. By chance alone a /24 has
// its turn in one search of fifteen, and these are worth one in each: at every address of the two
// small ones the CDN answers for the names it has, and at three in five of the large one's, where of
// all of Cloudflare's it does at two in five (from GitHub's machines, 300 addresses of each range,
// January 2027).
var cleanRanges = []string{"104.16.0.0/12", "172.64.155.0/24", "104.18.128.0/20"}

const cleanShare = 10

// Errors of ScanCDN.
var (
	// ErrCDNScanning is returned while another search of a CDN runs.
	ErrCDNScanning = errors.New("engine: a search of a CDN is already running")
	// ErrNoCDN is returned for a chain, or a profile, not through a CDN.
	ErrNoCDN = errors.New("engine: no way of the profile goes through a CDN")
)

const (
	// cdnScanTimeout bounds a search.
	cdnScanTimeout = 3 * time.Minute
	// cdnTryTimeout bounds the handshake at one address.
	cdnTryTimeout = 3 * time.Second
	// cdnTryParallel is how many addresses are tried at once.
	cdnTryParallel = 32
	// cdnCheckParallel is how many are checked whole at once.
	cdnCheckParallel = 4
	// cdnCheckSize is with how much a way is filled at an address, at the
	// least, for it to be one that works: some networks stop every connection
	// to a CDN after 75 to 105 KB, whatever its address (short.go).
	cdnCheckSize = 2 * transport.ProofSize
)

// cdnChain is the index and the session options of p's way through a CDN, over a
// WebSocket, at index, or, if index is -1, of its first whose own name is seen,
// else of its first.
func cdnChain(p config.Profile, index int) (int, config.Chain, error) {
	is := func(c config.Chain) bool { return c.Session != nil && c.Session.Type == nsession.CDNName }
	if index >= 0 {
		if index >= len(p.Chains) || !is(p.Chains[index]) {
			return 0, config.Chain{}, ErrNoCDN
		}
		return index, p.Chains[index], nil
	}
	first := -1
	for i, c := range p.Chains {
		if !is(c) {
			continue
		}
		if c.Session.Form() != config.FormECH && showsItself(c) {
			return i, c, nil
		}
		if first < 0 {
			first = i
		}
	}
	if first < 0 {
		return 0, config.Chain{}, ErrNoCDN
	}
	return first, p.Chains[first], nil
}

// cleanCandidates picks n addresses of Cloudflare's for a search that is not told where to search.
func cleanCandidates(n int) []netip.Addr {
	out := make([]netip.Addr, 0, n)
	seen := make(map[netip.Addr]bool, n)
	add := func(ranges []string, n int) {
		some, _ := cdnCandidates(ranges, n)
		for _, a := range some {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	for _, r := range cleanRanges {
		add([]string{r}, n/cleanShare)
	}
	for len(out) < n {
		add(CloudflareRanges, n-len(out))
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out
}

// cdnCandidates picks n addresses in ranges, each in another /24 while
// there are enough of them (an IPv6 prefix counts as 256 of them); then
// more in each, until there are n or all there are.
func cdnCandidates(ranges []string, n int) ([]netip.Addr, error) {
	type block struct {
		prefix netip.Prefix
		count  int
	}
	var blocks []block
	total := 0
	for _, r := range ranges {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, fmt.Errorf("%q is not a prefix (CIDR): %v", r, err)
		}
		p = p.Masked()
		count := 256
		if p.Addr().Is4() {
			count = 1
			if p.Bits() < 24 {
				count = 1 << (24 - p.Bits())
			}
		}
		blocks = append(blocks, block{p, count})
		total += count
	}
	if total == 0 {
		return nil, errors.New("no range to search")
	}
	// Which blocks, by their number across all ranges.
	var picks []int
	if n >= total {
		picks = rand.Perm(total)
	} else {
		seen := make(map[int]bool, n)
		for len(picks) < n {
			if i := rand.IntN(total); !seen[i] {
				seen[i] = true
				picks = append(picks, i)
			}
		}
	}
	out := make([]netip.Addr, 0, n)
	seen := make(map[netip.Addr]bool, n)
	from := rand.Uint32()
	for turn := uint32(0); len(out) < n && turn < 256; turn++ {
		for _, i := range picks {
			if len(out) == n {
				break
			}
			for _, b := range blocks {
				if i >= b.count {
					i -= b.count
					continue
				}
				if a, ok := cdnPick(b.prefix, i, from, turn); ok && !seen[a] {
					seen[a] = true
					out = append(out, a)
				}
				break
			}
		}
	}
	rand.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	return out, nil
}

// cdnPick is an address in p for a turn. For IPv4 it is in p's i-th /24, where each turn has another,
// the first one that from says, until there are no more; addresses ending in 0 or 255 are not picked
// where there is room. For IPv6 it is any.
func cdnPick(p netip.Prefix, i int, from, turn uint32) (netip.Addr, bool) {
	a := p.Addr().As16()
	if !p.Addr().Is4() {
		// Random bits after the prefix's.
		for k := p.Bits(); k < 128; k++ {
			if rand.IntN(2) == 1 {
				a[k/8] |= 1 << (7 - k%8)
			}
		}
		return netip.AddrFrom16(a), true
	}
	first := uint32(a[12])<<24 | uint32(a[13])<<16 | uint32(a[14])<<8 | uint32(a[15])
	room := uint32(1) << (32 - p.Bits()) // of what there is of a /24
	if p.Bits() <= 24 {
		first += uint32(i)<<8 + 1
		room = 254
	}
	if turn >= room {
		return netip.Addr{}, false
	}
	// From one to the next in steps of a prime that is no divisor of room, so that each comes once.
	at := first + ((from+uint32(i)*7919)%room+turn*89)%room
	return netip.AddrFrom4([4]byte{byte(at >> 24), byte(at >> 16), byte(at >> 8), byte(at)}), true
}

// ScanCDN starts a search for addresses of a CDN that work where its name
// does not (clean IPs), for a way of p through it: the CDN is asked, at
// addresses of ranges, for the way's name, as the way asks for it, and the
// way is then carried through the soonest to answer. Subscribers are told
// how it goes (Update.CDNScan). One search runs at a time.
func (e *Engine) ScanCDN(p config.Profile, o CDNScanOptions) error {
	index, c, err := cdnChain(p, o.Chain)
	if err != nil {
		return err
	}
	if o.Tries <= 0 {
		o.Tries = 400
	}
	if o.Tries > MaxCDNTries {
		return fmt.Errorf("engine: at most %d addresses are tried", MaxCDNTries)
	}
	if o.Want <= 0 {
		o.Want = 8
	}
	if o.URL == "" {
		o.URL = DefaultPingURL
	}
	candidates := cleanCandidates(o.Tries)
	if len(o.Ranges) > 0 {
		if candidates, err = cdnCandidates(o.Ranges, o.Tries); err != nil {
			return fmt.Errorf("engine: %w", err)
		}
	}
	_, server, err := nsession.CDNWay(c.Session.Options)
	if err != nil {
		return err
	}

	e.cdnScan.mu.Lock()
	if e.cdnScan.cancel != nil {
		e.cdnScan.mu.Unlock()
		return ErrCDNScanning
	}
	ctx, cancel := context.WithTimeout(context.Background(), cdnScanTimeout)
	e.cdnScan.cancel = cancel
	e.cdnScan.mu.Unlock()

	publish := func(u CDNScanUpdate) {
		u.Profile, u.Chain = p.ID, index
		if u.Found == nil {
			u.Found = []FoundAddress{}
		}
		e.hub.publish(Update{CDNScan: &u})
	}
	publish(CDNScanUpdate{State: "searching", Total: len(candidates)})
	go func() {
		defer func() {
			e.cdnScan.mu.Lock()
			e.cdnScan.cancel = nil
			e.cdnScan.mu.Unlock()
			cancel()
		}()
		found, tried, err := e.tryCDN(ctx, c, server.Port(), candidates, func(done int, found []FoundAddress) {
			publish(CDNScanUpdate{State: "searching", Done: done, Total: len(candidates), Found: found})
		})
		end := CDNScanUpdate{State: "done", Done: tried, Total: len(candidates)}
		if err == nil && len(found) > 0 && ctx.Err() == nil {
			best := found[:min(len(found), o.Want)]
			publish(CDNScanUpdate{State: "checking", Total: len(best), Found: found})
			e.checkCDN(ctx, c, best, o.URL, func(done int) {
				publish(CDNScanUpdate{State: "checking", Done: done, Total: len(best), Found: found})
			})
			end.Done, end.Total = len(best), len(best)
			var works []FoundAddress
			for _, f := range best {
				if f.Works {
					works = append(works, f)
				}
			}
			found = works
		}
		end.Found = found
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			end.State = "cancelled"
		case err != nil:
			end.State, end.Error = "failed", err.Error()
		case len(found) == 0:
			end.State, end.Error = "failed", "the CDN carried the way at none of the addresses tried: try again, or other ranges"
		}
		if len(found) > 0 && o.Done != nil {
			list := make([]string, len(found))
			for i, f := range found {
				list[i] = f.Address
			}
			o.Done(index, list)
		}
		publish(end)
	}()
	return nil
}

// tryCDN asks the CDN of way c for its name at each candidate (port
// port), cdnTryParallel at once, and returns where it answered, the
// soonest first, and how many were tried.
func (e *Engine) tryCDN(ctx context.Context, c config.Chain, port uint16, candidates []netip.Addr, progress func(done int, found []FoundAddress)) ([]FoundAddress, int, error) {
	env := transport.Env{Logger: e.log, Names: e.names}
	below, err := e.buildBelow(ctx, env, c)
	if err != nil {
		return nil, 0, err
	}
	defer func() {
		for _, st := range below {
			st.Close()
		}
	}()
	top := below[0]

	var (
		mu    sync.Mutex
		found []FoundAddress
		done  int
		last  time.Time
	)
	work := make(chan netip.Addr)
	var wg sync.WaitGroup
	for range min(cdnTryParallel, len(candidates)) {
		wg.Go(func() {
			for a := range work {
				at := transport.AddressFromAddrPort(netip.AddrPortFrom(a, port))
				tctx, cancel := context.WithTimeout(ctx, cdnTryTimeout)
				took, err := nsession.CDNProbe(tctx, top, c.Session.Options, at)
				cancel()
				mu.Lock()
				done++
				if err == nil {
					found = append(found, FoundAddress{Address: a.String(), RTTMS: max(took.Milliseconds(), 1)})
				}
				if time.Since(last) >= scanEvery {
					last = time.Now()
					progress(done, sortedFound(found))
				}
				mu.Unlock()
			}
		})
	}
feed:
	for _, a := range candidates {
		select {
		case work <- a:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	return sortedFound(found), done, nil
}

// buildBelow builds the stages of c below its session, the top one first.
func (e *Engine) buildBelow(ctx context.Context, env transport.Env, c config.Chain) ([]transport.Stage, error) {
	stages := []struct {
		kind  transport.Kind
		stage config.Stage
	}{{transport.KindCarrier, c.Carrier}}
	if c.Wire != nil {
		stages = append(stages, struct {
			kind  transport.Kind
			stage config.Stage
		}{transport.KindWire, *c.Wire})
	}
	var built []transport.Stage
	var below transport.Stage
	for _, s := range stages {
		spec, err := e.cfg.Registry.Lookup(s.kind, s.stage.Type)
		if err == nil {
			below, err = spec.New(ctx, env, below, s.stage.Options)
		}
		if err != nil {
			for _, st := range built {
				st.Close()
			}
			return nil, err
		}
		built = append([]transport.Stage{below}, built...)
	}
	return built, nil
}

// checkCDN carries way c through each of found, cdnCheckParallel at
// once, and marks those it was carried through.
func (e *Engine) checkCDN(ctx context.Context, c config.Chain, found []FoundAddress, url string, progress func(done int)) {
	var mu sync.Mutex
	done := 0
	work := make(chan int)
	var wg sync.WaitGroup
	for range min(cdnCheckParallel, len(found)) {
		wg.Go(func() {
			for i := range work {
				one, err := onlyAt(c, found[i].Address)
				if err == nil {
					var r PingResult
					e.pingChain(ctx, one, PingOptions{URL: url, Timeout: 8 * time.Second, proves: cdnCheckSize}, &r)
					found[i].Works = r.MS > 0
				}
				mu.Lock()
				done++
				progress(done)
				mu.Unlock()
			}
		})
	}
feed:
	for i := range found {
		select {
		case work <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
}

// onlyAt is way c reaching its CDN at address alone (an IP, the way's
// port).
func onlyAt(c config.Chain, address string) (config.Chain, error) {
	var opts map[string]any
	if err := json.Unmarshal(c.Session.Options, &opts); err != nil {
		return config.Chain{}, err
	}
	_, server, err := nsession.CDNWay(c.Session.Options)
	if err != nil {
		return config.Chain{}, err
	}
	a, err := netip.ParseAddr(address)
	if err != nil {
		return config.Chain{}, err
	}
	opts["server"] = netip.AddrPortFrom(a, server.Port()).String()
	opts["only"] = true
	delete(opts, "servers")
	raw, err := json.Marshal(opts)
	if err != nil {
		return config.Chain{}, err
	}
	s := *c.Session
	s.Options = raw
	c.Session = &s
	c.Off = false
	return c, nil
}

// sortedFound is a copy of found, the soonest first.
func sortedFound(found []FoundAddress) []FoundAddress {
	out := slices.Clone(found)
	slices.SortFunc(out, func(a, b FoundAddress) int { return cmp.Compare(a.RTTMS, b.RTTMS) })
	return out
}

// CancelCDNScan calls the search of a CDN under way off, and reports
// whether there was one.
func (e *Engine) CancelCDNScan() bool {
	e.cdnScan.mu.Lock()
	defer e.cdnScan.mu.Unlock()
	if e.cdnScan.cancel == nil {
		return false
	}
	e.cdnScan.cancel()
	return true
}
