// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
)

// Pinging profiles tells how soon each answers, so that one is chosen
// among many, as a subscription with a server each gives: each is built
// alone, its ways raced as connecting does (over DNS last), and a page is
// asked for through it; what it took, from the first packet to the page's
// answer, is its time. The profile the engine is connected over is asked
// through the tunnel it has, which is not built again. Profiles that hold
// what another holds (a WARP device) are pinged one after the other, and
// one that holds what the connected profile holds is left alone: building
// it would take the device from the tunnel in use.

// PingOptions say how profiles are pinged.
type PingOptions struct {
	// URL is the page asked for (http or https): DefaultPingURL if empty.
	URL string
	// Timeout bounds each profile: 5 s if 0.
	Timeout time.Duration
	// Parallel is how many profiles at once: 4 if 0.
	Parallel int
	// Ways times each way of a profile on its own, instead of the first
	// that is built, and says which answered soonest: the way to connect
	// over. Ways over DNS are the soonest only when no other answered.
	// Of each kind of way at each address only its best form is timed
	// (the one in use, else as the ways did lately), the others said to
	// be of the same kind: each way timed is a new connection to the
	// server, under the cap (limit.go).
	Ways bool
	// Forms, with Ways, times every form of each kind too.
	Forms bool
}

// DefaultPingURL is a page that answers 204 at once, for the asking.
const DefaultPingURL = "http://connectivitycheck.gstatic.com/generate_204"

// Ping's bounds.
const (
	MaxPingTimeout  = 30 * time.Second
	MaxPingParallel = 16
)

// PingResult is how soon a profile answered.
type PingResult struct {
	ID string `json:"id"`
	// MS is how long it took; 0 when it did not answer.
	MS int64 `json:"ms,omitempty"`
	// Reason says, in a word, why not: timeout, in_use (it holds what
	// the tunnel in use holds), refused, no_way (every way off), other.
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
	// Way, with PingOptions.Ways, is the index of the way that answered
	// soonest, which MS is of; Ways how each did, in the profile's order.
	Way  *int      `json:"way,omitempty"`
	Ways []WayPing `json:"ways,omitempty"`
}

// WayPing is how soon one way of a profile answered.
type WayPing struct {
	Way    int    `json:"way"`
	MS     int64  `json:"ms,omitempty"`
	Reason string `json:"reason,omitempty"`
	// As, with Reason "same_kind", is the way of the same kind at the
	// same address that was timed in its place.
	As *int `json:"as,omitempty"`
}

// ErrPingOptions is returned for options out of bounds.
var ErrPingOptions = errors.New("engine: ping: options out of bounds")

// Ping pings profiles, at most o.Parallel at once, and returns how each
// did, in their order.
func (e *Engine) Ping(ctx context.Context, profiles []config.Profile, o PingOptions) ([]PingResult, error) {
	if o.URL == "" {
		o.URL = DefaultPingURL
	}
	if u, err := url.Parse(o.URL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("%w: %q is not a page's address", ErrPingOptions, o.URL)
	}
	if o.Timeout == 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Parallel == 0 {
		o.Parallel = 4
	}
	if o.Timeout < 0 || o.Timeout > MaxPingTimeout || o.Parallel < 0 || o.Parallel > MaxPingParallel {
		return nil, fmt.Errorf("%w: timeout up to %v, at most %d at once", ErrPingOptions, MaxPingTimeout, MaxPingParallel)
	}

	st := e.Status()
	connected := ""
	current := "" // the way in use, by its digest
	var inUse, inUseWay []string
	if st.State == StateConnected {
		connected = st.Profile
		for _, p := range profiles {
			if p.ID == connected {
				for _, c := range p.Chains {
					inUse = append(inUse, chain.Holds(e.cfg.Registry, c)...)
				}
			}
		}
		if o.Ways {
			look := make(chan lookReply, 1)
			if err := e.send(ctx, command{look: look}); err == nil {
				if at := <-look; at.err == nil && at.profile.ID == connected && at.index < len(at.profile.Chains) {
					current = at.profile.Chains[at.index].Digest()
					inUseWay = chain.Holds(e.cfg.Registry, at.profile.Chains[at.index])
				}
			}
		}
	}

	// One lock for each thing held: profiles holding the same take turns.
	var locksMu sync.Mutex
	locks := map[string]*sync.Mutex{}
	lockAll := func(names []string) func() {
		names = slices.Clone(names)
		sort.Strings(names)
		names = slices.Compact(names)
		var held []*sync.Mutex
		for _, n := range names {
			locksMu.Lock()
			l := locks[n]
			if l == nil {
				l = &sync.Mutex{}
				locks[n] = l
			}
			locksMu.Unlock()
			l.Lock()
			held = append(held, l)
		}
		return func() {
			for _, l := range held {
				l.Unlock()
			}
		}
	}

	out := make([]PingResult, len(profiles))
	slots := make(chan struct{}, o.Parallel)
	var wg sync.WaitGroup
	for i, p := range profiles {
		out[i].ID = p.ID
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				out[i].Reason, out[i].Error = "timeout", ctx.Err().Error()
				return
			}
			defer func() { <-slots }()
			r := &out[i]
			if o.Ways {
				way, held := -1, inUse
				if p.ID == connected {
					way, held = slices.IndexFunc(p.Chains, func(c config.Chain) bool { return c.Digest() == current }), inUseWay
				}
				e.pingWays(ctx, p, o, r, way, held, lockAll)
				return
			}
			if p.ID == connected {
				e.pingThrough(ctx, o, r)
				return
			}
			var holds []string
			for _, c := range p.Chains {
				holds = append(holds, chain.Holds(e.cfg.Registry, c)...)
			}
			for _, h := range holds {
				if slices.Contains(inUse, h) {
					r.Reason = "in_use"
					return
				}
			}
			unlock := lockAll(holds)
			defer unlock()
			e.pingAlone(ctx, p, o, r)
		}()
	}
	wg.Wait()
	return out, nil
}

// pingWays times each way of p on its own: the way in use (current)
// through the tunnel, the others built alone, at once unless they hold
// what another being built holds, and never one that holds what the way
// in use holds (held). The soonest answer is p's, ways over DNS only when
// no other answered.
func (e *Engine) pingWays(ctx context.Context, p config.Profile, o PingOptions, r *PingResult, current int, held []string, lockAll func([]string) func()) {
	var ways []int
	for i, c := range p.Chains {
		if !c.Off {
			ways = append(ways, i)
		}
	}
	if len(ways) == 0 {
		r.Reason = "no_way"
		return
	}
	r.Ways = make([]WayPing, len(ways))
	errs := make([]string, len(ways))
	// Of each kind of way at each address, its best form alone: the way
	// in use, else the first as the ways did lately.
	timedAs := map[int]int{}
	if !o.Forms {
		network := ""
		if e.cfg.Network != nil {
			network = e.cfg.Network()
		}
		best := map[string]int{}
		order := e.orderFresh(p.Chains, "", network, time.Now())
		if current >= 0 {
			order = append([]int{current}, slices.DeleteFunc(order, func(i int) bool { return i == current })...)
		}
		for _, i := range order {
			c := p.Chains[i]
			if !slices.Contains(ways, i) || c.OverDNS() {
				continue
			}
			k := e.steady.key(c)
			if k == "" {
				continue
			}
			k += " " + kindOf(c)
			if b, ok := best[k]; ok {
				timedAs[i] = b
			} else {
				best[k] = i
			}
		}
	}
	var wg sync.WaitGroup
	for k, i := range ways {
		if as, ok := timedAs[i]; ok {
			r.Ways[k] = WayPing{Way: i, Reason: "same_kind", As: &as}
			continue
		}
		wg.Go(func() {
			w := PingResult{}
			switch {
			case i == current:
				e.pingThrough(ctx, o, &w)
			default:
				holds := chain.Holds(e.cfg.Registry, p.Chains[i])
				if slices.ContainsFunc(holds, func(h string) bool { return slices.Contains(held, h) }) {
					w.Reason = "in_use"
					break
				}
				unlock := lockAll(holds)
				e.pingChain(ctx, p.Chains[i], o, &w)
				unlock()
			}
			r.Ways[k] = WayPing{Way: i, MS: w.MS, Reason: w.Reason}
			errs[k] = w.Error
		})
	}
	wg.Wait()
	best := soonest(p.Chains, r.Ways)
	if best < 0 {
		// Why none answered: in use if each was, else the first way's
		// reason that is not.
		r.Reason = "in_use"
		for k, w := range r.Ways {
			if w.Reason != "in_use" {
				r.Reason, r.Error = w.Reason, errs[k]
				break
			}
		}
		return
	}
	r.MS = r.Ways[best].MS
	way := r.Ways[best].Way
	r.Way = &way
}

// soonest returns the place in ways of the way that answered soonest, one
// over DNS only when no other answered; -1 when none did.
func soonest(chains []config.Chain, ways []WayPing) int {
	best := -1
	for k, w := range ways {
		if w.MS == 0 {
			continue
		}
		if best < 0 {
			best = k
			continue
		}
		b := ways[best]
		dnsW, dnsB := chains[w.Way].OverDNS(), chains[b.Way].OverDNS()
		if (dnsB && !dnsW) || (dnsW == dnsB && w.MS < b.MS) {
			best = k
		}
	}
	return best
}

// pingChain builds one way alone, once the cap lets it be made, and asks
// for the page through it.
func (e *Engine) pingChain(ctx context.Context, c config.Chain, o PingOptions, r *PingResult) {
	if err := e.waitCap(ctx, c); err != nil {
		r.took(time.Now(), err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	start := time.Now()
	ch, err := chain.Build(ctx, e.cfg.Registry, transport.Env{Logger: e.log, Pace: e.paceOf(c, true), Web: e.web(), RTC: e.rtc(), Names: e.names, CDN: e.cdnAddresses, System: e.systemResolvers}, c)
	if err != nil {
		r.took(start, err)
		return
	}
	defer ch.Close()
	d, err := ch.Dialer()
	if err != nil {
		r.took(start, err)
		return
	}
	err = askPage(ctx, o.URL, func(ctx context.Context, address string) (net.Conn, error) {
		dst, err := transport.ParseAddress(address)
		if err != nil {
			return nil, err
		}
		return d.DialStream(ctx, dst)
	})
	r.took(start, err)
}

// pingThrough asks for the page through the tunnel in use.
func (e *Engine) pingThrough(ctx context.Context, o PingOptions, r *PingResult) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	start := time.Now()
	err := askPage(ctx, o.URL, func(ctx context.Context, address string) (net.Conn, error) {
		dst, err := transport.ParseAddress(address)
		if err != nil {
			return nil, err
		}
		return e.out.DialStream(ctx, dst)
	})
	r.took(start, err)
}

// pingAlone builds p's ways, raced, and asks for the page through the
// first that is built.
func (e *Engine) pingAlone(ctx context.Context, p config.Profile, o PingOptions, r *PingResult) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var order []int
	for i, c := range p.Chains {
		if !c.Off {
			order = append(order, i)
		}
	}
	if len(order) == 0 {
		r.Reason = "no_way"
		return
	}
	order = config.DNSLast(p.Chains, order)
	holds := make([][]string, len(p.Chains))
	start := time.Now()
	result := chain.Race(ctx, order, holds, chain.RaceAfter, func(ctx context.Context, i int) (*chain.Chain, error) {
		if err := e.waitCap(ctx, p.Chains[i]); err != nil {
			return nil, err
		}
		return chain.Build(ctx, e.cfg.Registry, transport.Env{Logger: e.log, Pace: e.paceOf(p.Chains[i], true), Web: e.web(), RTC: e.rtc(), Names: e.names, CDN: e.cdnAddresses, System: e.systemResolvers}, p.Chains[i])
	})
	if result.Chain == nil {
		err := ctx.Err()
		if len(result.Failures) > 0 {
			err = result.Failures[0].Err
		}
		if err == nil {
			err = errors.New("no way was built")
		}
		r.took(start, err)
		return
	}
	defer func() {
		result.Chain.Close()
	}()
	d, err := result.Chain.Dialer()
	if err != nil {
		r.took(start, err)
		return
	}
	err = askPage(ctx, o.URL, func(ctx context.Context, address string) (net.Conn, error) {
		dst, err := transport.ParseAddress(address)
		if err != nil {
			return nil, err
		}
		return d.DialStream(ctx, dst)
	})
	r.took(start, err)
}

func (r *PingResult) took(start time.Time, err error) {
	if err == nil {
		r.MS = max(1, time.Since(start).Milliseconds())
		return
	}
	r.Error = err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		r.Reason = "timeout"
	default:
		var t interface{ Timeout() bool }
		if errors.As(err, &t) && t.Timeout() {
			r.Reason = "timeout"
		} else {
			r.Reason = "other"
		}
	}
}

// askPage asks for the page at raw over connections dial makes, and reads
// its answer: any status will do, it is the server's word.
func askPage(ctx context.Context, raw string, dial func(context.Context, string) (net.Conn, error)) error {
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         func(ctx context.Context, _, address string) (net.Conn, error) { return dial(ctx, address) },
		TLSHandshakeTimeout: 10 * time.Second,
		DisableKeepAlives:   true,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "Novra")
	resp, err := (&http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	return nil
}
