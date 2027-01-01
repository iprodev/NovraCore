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

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/redact"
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
	// Found are the addresses the CDN answered at, the soonest first; at the
	// end those that carried the way, or, where none did, those at which its
	// server answered and the network stopped it soon after (Stopped).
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
	// Stopped is set for one where the way's server answered, and the network
	// stopped the connection after its first packets: short connections, each of
	// which is over by then, do with that (short.go).
	Stopped bool `json:"stopped,omitempty"`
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
	// Want is how many that carry the way are looked for, among the soonest: 8
	// if 0. At most cdnCheckMost times as many are tried.
	Want int
	// URL is the page asked for through the way to check it whole:
	// DefaultPingURL if empty.
	URL string
	// Done, if set, is called with the addresses that were found in the end
	// (CDNScanUpdate.Found), once the search is over and found some, before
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
// its turn in one search of fifteen. These are worth it: the CDN answers for a name of its own at
// every address of the two small ones, and at half of the large one's, where of all of Cloudflare's
// it does at two in five (from GitHub's machines, 300 addresses of each range, January 2027).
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
	// cdnTryParallel is how many addresses are tried at once; where none of the first as
	// many answers they are asked in another way (cdnAsks), for no more than cdnNamesMost
	// names of others'.
	cdnTryParallel = 32
	cdnNamesMost   = 6
	// cdnCheckParallel is how many are checked whole at once, and cdnCheckMost how many
	// for each that is wanted: a CDN does not serve every name at every address.
	cdnCheckParallel = 4
	cdnCheckMost     = 3
	// cdnCarryTimeout bounds the way in one form at one address.
	cdnCarryTimeout = 8 * time.Second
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

// cdnAsks is how a search asks the CDN of c whether it answers at an address, in turn. That is all
// the first round is to find, and where the way's own name is stopped no address seems to: so it
// is asked for the names that the network is known to let through, those that decoys show, which a
// filter has no reason to stop. Another CDN than Cloudflare has none of them: last it is asked for
// the way's own name, as it is and then cut in two; or in the way's own form, where its name is never
// shown.
func (e *Engine) cdnAsks(network string, c config.Chain) (asks []nsession.CDNAsk) {
	now, _ := e.hellosOn(network, c.Peer())
	names := e.knownOf(network, c).Order(now.Names)
	for _, name := range names[:min(len(names), cdnNamesMost)] {
		asks = append(asks, nsession.CDNAsk{Name: name, Form: hellos.Whole})
	}
	if !showsItself(c) || c.Session.Form() == config.FormECH {
		return append(asks, nsession.CDNAsk{})
	}
	return append(asks, nsession.CDNAsk{Form: hellos.Whole}, nsession.CDNAsk{Form: hellos.Split})
}

// cdnForms are the ways of p that go as c does, through the CDN to the same server under the same
// name, in the order that their forms are tried in on network; c alone, where they are all off.
func (e *Engine) cdnForms(network string, p config.Profile, c config.Chain) (ways []config.Chain) {
	host, _, _ := nsession.CDNWay(c.Session.Options)
	var order []int
	for i, o := range p.Chains {
		if o.Off || o.Session == nil || o.Session.Type != nsession.CDNName || o.Peer() != c.Peer() {
			continue
		}
		if name, _, err := nsession.CDNWay(o.Session.Options); err == nil && name == host {
			order = append(order, i)
		}
	}
	if len(order) == 0 {
		return []config.Chain{c}
	}
	for _, i := range e.byForms(network, p.Chains, order) {
		ways = append(ways, p.Chains[i])
	}
	return ways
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
// does not (clean IPs), for a way of p through it: the CDN is asked at
// addresses of ranges whether it answers there (cdnAsks), and the way is then
// carried through the soonest that did, in each form that the server has it in,
// until as many as are wanted carried it. Subscribers are told how it goes
// (Update.CDNScan). One search runs at a time.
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
	e.noteHellos(p.ID, p.Chains)
	network := e.networkNow()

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
		found, tried, err := e.tryCDN(ctx, c, server.Port(), e.cdnAsks(network, c), candidates, func(done int, found []FoundAddress) {
			publish(CDNScanUpdate{State: "searching", Done: done, Total: len(candidates), Found: found})
		})
		end := CDNScanUpdate{State: "done", Done: tried, Total: len(candidates)}
		if err == nil && len(found) > 0 && ctx.Err() == nil {
			best := found[:min(len(found), cdnCheckMost*o.Want)]
			checked := func(done, total int) {
				publish(CDNScanUpdate{State: "checking", Done: done, Total: total, Found: found})
			}
			checked(0, min(len(best), o.Want))
			end.Done = e.checkCDN(ctx, e.cdnForms(network, p, c), best, o.Want, o.URL, checked)
			end.Total = end.Done
			found = foundCDN(best, o.Want)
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
		e.log.Info("a search for addresses of the CDN is over", "state", end.State, "tried", tried, "found", len(found), "the way stopped soon at them", len(found) > 0 && !found[0].Works)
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

// foundCDN are those of checked that carried the way; or, where none did, those at which its server
// answered, no more than want.
func foundCDN(checked []FoundAddress, want int) (found []FoundAddress) {
	for _, f := range checked {
		if f.Works {
			found = append(found, f)
		}
	}
	if len(found) > 0 {
		return found
	}
	for _, f := range checked {
		if f.Stopped && len(found) < want {
			found = append(found, f)
		}
	}
	return found
}

// tryCDN asks the CDN of way c at each candidate (port port), cdnTryParallel at
// once, and returns where it answered, the soonest first, and how many were
// tried. It is asked in the first of asks that is answered at any of the first
// candidates: where none of them answers they are all asked in the next. Where
// they answer in none of these ways the others have their turn, as many at a
// time, in each of them by turns.
func (e *Engine) tryCDN(ctx context.Context, c config.Chain, port uint16, asks []nsession.CDNAsk, candidates []netip.Addr, progress func(done int, found []FoundAddress)) (found []FoundAddress, tried int, err error) {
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
	env = transport.Env{CDN: e.cdnWays(c)}
	var (
		last time.Time
		told int // that so many are done, which the same ones asked in another way do not take back
	)
	round := func(ask nsession.CDNAsk, first, others []netip.Addr) (done int) {
		var (
			mu sync.Mutex
			wg sync.WaitGroup
			// left are those of first that are not done; answered is closed once one of them
			// answered, and none, once none did.
			left           = len(first)
			answered, none = make(chan struct{}), make(chan struct{})
			more           = make(chan netip.Addr)
		)
		try := func(a netip.Addr) {
			at := transport.AddressFromAddrPort(netip.AddrPortFrom(a, port))
			tctx, cancel := context.WithTimeout(ctx, cdnTryTimeout)
			took, err := nsession.CDNProbe(tctx, env, below[0], c.Session.Options, at, ask)
			cancel()
			mu.Lock()
			defer mu.Unlock()
			if done++; err == nil {
				if found = append(found, FoundAddress{Address: a.String(), RTTMS: max(took.Milliseconds(), 1)}); len(found) == 1 {
					close(answered)
				}
			}
			if left--; left == 0 && len(found) == 0 {
				close(none)
			}
			if time.Since(last) >= scanEvery {
				last, told = time.Now(), max(told, tried+done)
				progress(told, sortedFound(found))
			}
		}
		for _, a := range first {
			wg.Go(func() {
				try(a)
				for a := range more {
					try(a)
				}
			})
		}
		select {
		case <-answered:
		feed:
			for _, a := range others {
				select {
				case more <- a:
				case <-ctx.Done():
					break feed
				}
			}
		case <-none:
		case <-ctx.Done():
		}
		close(more)
		wg.Wait()
		name := redact.Shown("the way's own")
		if ask.Name != "" {
			name = redact.Shown(ask.Name)
		}
		e.log.Debug("the CDN was asked whether it answers", "name", name, "form", ask.Form, "addresses", done, "answered at", len(found))
		return done
	}
	for turn := 0; len(candidates) > 0 && len(found) == 0 && ctx.Err() == nil; turn++ {
		n := min(len(candidates), cdnTryParallel)
		done := round(asks[turn%len(asks)], candidates[:n], candidates[n:])
		if len(found) > 0 || turn >= len(asks)-1 {
			tried, candidates = tried+done, candidates[n:]
		}
	}
	return sortedFound(found), tried, nil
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

// checkCDN carries ways, those of one server through the CDN in the forms it has, through found, the
// soonest first, cdnCheckParallel at once, until want of them carried it or there are no more; and
// marks those that did, and those at which its server answered and the network stopped it. Where that is
// all that becomes of want of them none does better: it is the network that stops every one. done is
// how many were tried. The form that was carried last goes first at the next address.
func (e *Engine) checkCDN(ctx context.Context, ways []config.Chain, found []FoundAddress, want int, url string, progress func(done, total int)) (done int) {
	var (
		mu                   sync.Mutex
		ended                = sync.NewCond(&mu)
		next, works, stopped int
		order                = make([]int, len(ways))
	)
	for i := range order {
		order[i] = i
	}
	// got is how many there are of what is looked for.
	got := func() int {
		if works == 0 {
			return stopped
		}
		return works
	}
	var wg sync.WaitGroup
	for range min(cdnCheckParallel, len(found)) {
		wg.Go(func() {
			mu.Lock()
			defer mu.Unlock()
			for {
				// No more are under way than may be wanted.
				for got() < want && next < len(found) && next-done >= want-got() {
					ended.Wait()
				}
				if got() >= want || next >= len(found) || ctx.Err() != nil {
					return
				}
				f := &found[next]
				next++
				// Where it was so at one already with two of them it is not for what they show.
				most := 2
				if stopped > 0 && works == 0 {
					most = 1
				}
				mu.Unlock()
				by, came := e.carriedAt(ctx, ways, f.Address, url, most, func() []int {
					mu.Lock()
					defer mu.Unlock()
					return slices.Clone(order)
				})
				mu.Lock()
				done++
				switch {
				case by >= 0:
					f.Works = true
					works++
					order = append([]int{by}, slices.DeleteFunc(order, func(i int) bool { return i == by })...)
				case came:
					f.Stopped = true
					stopped++
				}
				progress(done, min(len(found), done+max(want-got(), 0)))
				ended.Broadcast()
			}
		})
	}
	wg.Wait()
	return done
}

// carriedAt carries the ways, in the order they are to be tried in, through address until one is: which
// that is, or -1; and whether the server answered by any. Another form is tried where the network
// stopped the one before, or nothing was heard of it, and not where the CDN answered and does not have
// the server there, nor once so many as most came up and were stopped after their first packets. If one
// was cut, and none was carried, they are tried once more.
func (e *Engine) carriedAt(ctx context.Context, ways []config.Chain, address, url string, most int, order func() []int) (by int, came bool) {
	for range 2 {
		cut, stopped := false, 0
		for _, i := range order() {
			one, err := onlyAt(ways[i], address)
			if err != nil {
				continue
			}
			steps, up := phase.New(), false
			did, err := e.ping(phase.With(ctx, steps), one, PingOptions{URL: url, Timeout: cdnCarryTimeout, proves: cdnCheckSize, came: func() { up = true }})
			if err == nil {
				did.ch.Close()
				return i, true
			}
			e.log.Debug("the way was not carried through an address of the CDN", "chain", one.Stages(), "why", why(err), "err", err, "steps", steps.String())
			switch {
			case ctx.Err() != nil:
				return -1, came
			case errors.Is(err, errChoked) || up && cutOrSilent(err, steps.Milliseconds()):
				came = true
				if stopped++; stopped >= most {
					return -1, true
				}
			case !cutOrSilent(err, steps.Milliseconds()):
				return -1, came
			}
			cut = cut || why(err) == "reset"
		}
		if !cut || came {
			break
		}
	}
	return -1, came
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
