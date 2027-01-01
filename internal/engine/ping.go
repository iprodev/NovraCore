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
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
)

// Pinging profiles tells how soon each answers, so that one is chosen
// among many, as a subscription with a server each gives: each is built
// alone, its ways raced as connecting does (over DNS last), and a page is
// asked for through it; what it took, from the first packet to the page's
// answer, is its time. Its server fills it meanwhile, over the one
// connection: a way the network stops after its first packets is not one
// that answers (prove.go). The profile the engine is connected over is asked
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
	// be of the same kind.
	Ways bool
	// Forms, with Ways, times every form of each kind too.
	Forms bool
	// proves is with how much, at the least, a way is filled (short.go).
	proves uint64
	// came, if set, is called once a way is up: its server answered.
	came func()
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
	// the tunnel in use holds), refused, no_way (every way off), choked (it
	// connected, and the network let nothing through after the first
	// packets), other.
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
	// Health is "healthy" where 64 KiB came over the one connection, and
	// "choked" as in Reason; "unknown" where they did not all come, but
	// nothing says that the way was stopped: the server does not send them,
	// or the line is slow; "" where it is not asked: a way over DNS, or one
	// that is not to a Novra server.
	Health string `json:"health,omitempty"`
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
	Health string `json:"health,omitempty"`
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
		e.noteHellos(p.ID, p.Chains)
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
	none := e.Unwritten(p.Chains)
	for i, c := range p.Chains {
		if !c.Off && !slices.Contains(none, i) {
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
			r.Ways[k] = WayPing{Way: i, MS: w.MS, Reason: w.Reason, Health: w.Health}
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
	r.MS, r.Health = r.Ways[best].MS, r.Ways[best].Health
	way := r.Ways[best].Way
	r.Way = &way
}

// soonest returns the place in ways of the way that answered soonest, one
// not known to carry only when none that is answered, and one over DNS only
// when no other did; -1 when none did.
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
		notW, notB := w.Health == "unknown", b.Health == "unknown"
		switch {
		case dnsW != dnsB:
			if dnsB {
				best = k
			}
		case notW != notB:
			if notB {
				best = k
			}
		case w.MS < b.MS:
			best = k
		}
	}
	return best
}

// pingMore is how much longer than PingOptions.Timeout a way that answered
// is waited for, to see that it carries more than its first bytes.
const pingMore = 5 * time.Second

// pinged is a way built alone, and how it answered.
type pinged struct {
	ch   *chain.Chain
	took time.Duration // until the page's answer
	// health is PingResult.Health.
	health string
}

// ping builds one way alone, asks for the page through it, and has it filled
// (prove.go) meanwhile. The way is the caller's to close.
func (e *Engine) ping(ctx context.Context, c config.Chain, o PingOptions) (pinged, error) {
	start := time.Now()
	bctx, cancel := context.WithDeadline(ctx, start.Add(o.Timeout))
	defer cancel()
	c = e.warpReady(e.networkNow(), c)
	env := e.envAlone(c)
	env.ProveSize = max(env.ProveSize, o.proves)
	ch, err := chain.Build(bctx, e.cfg.Registry, env, c)
	if err != nil {
		return pinged{}, err
	}
	if o.came != nil {
		o.came()
	}
	quiet(ch, true)
	d, err := ch.Dialer()
	if err != nil {
		ch.Close()
		return pinged{}, err
	}
	did := pinged{ch: ch}
	pctx, stop := context.WithCancel(ctx)
	defer stop()
	asked := make(chan error, 1)
	go func() {
		err := askPage(bctx, o.URL, func(ctx context.Context, address string) (net.Conn, error) {
			dst, err := transport.ParseAddress(address)
			if err != nil {
				return nil, err
			}
			return d.DialStream(ctx, dst)
		})
		did.took = time.Since(start)
		if err != nil {
			stop()
		}
		asked <- err
	}()
	p := prove(pctx, ch, pingMore, nil)
	if p.health == choked {
		cancel()
		<-asked
		ch.Close()
		return pinged{}, errChoked
	}
	if err := <-asked; err != nil {
		ch.Close()
		return pinged{}, err
	}
	switch {
	case p.health == healthy:
		did.health = string(healthy)
	case c.Peer() != "" && !c.OverDNS():
		did.health = "unknown"
	}
	return did, nil
}

// pingChain pings one way alone.
func (e *Engine) pingChain(ctx context.Context, c config.Chain, o PingOptions, r *PingResult) {
	did, err := e.ping(ctx, c, o)
	if err == nil {
		did.ch.Close()
	}
	r.took(did, err)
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
	did := pinged{took: time.Since(start)}
	if carriedFill(e.out.active()) {
		did.health = string(healthy)
	}
	r.took(did, err)
}

// pingAlone pings p's ways, raced: the first that answers, and is not
// stopped by the network after its first bytes, is what p is timed by.
func (e *Engine) pingAlone(ctx context.Context, p config.Profile, o PingOptions, r *PingResult) {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout+pingMore)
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
	network := e.networkNow()
	order = config.DNSLast(p.Chains, e.byForms(network, p.Chains, order))
	now := newRound()
	turn := func(i int) chain.Turn {
		switch c := p.Chains[i]; {
		case e.helloWaits(network, c):
			return chain.NotYet
		case roadOf(c) != none && now.stoppedBeside(c), now.late(c):
			return chain.Behind
		}
		return chain.InTurn
	}
	start := time.Now()
	var mu sync.Mutex
	did := map[int]pinged{}
	result := chain.Race(ctx, order, make([][]string, len(p.Chains)), turn, chain.RaceAfter, func(ctx context.Context, i int) (*chain.Chain, error) {
		// The time each has is what is left of the profile's.
		o := o
		o.Timeout = max(time.Until(start.Add(o.Timeout)), time.Millisecond)
		before := time.Since(start)
		steps := phase.New()
		defer now.begins(i, p.Chains[i], steps)()
		one, err := e.ping(phase.With(ctx, steps), p.Chains[i], o)
		if err != nil {
			if errors.Is(err, errChoked) || cutOrSilent(err, steps.Milliseconds()) {
				now.stopped(p.Chains[i], why(err) == "reset")
			}
			if errors.Is(err, errChoked) {
				now.silentAfter(i, p.Chains[i], true)
			}
			return nil, err
		}
		one.took += before
		mu.Lock()
		did[i] = one
		mu.Unlock()
		return one.ch, nil
	})
	if result.Chain == nil {
		err := ctx.Err()
		if len(result.Failures) > 0 {
			err = result.Failures[0].Err
		}
		if err == nil {
			err = errors.New("no way was built")
		}
		r.took(pinged{}, err)
		return
	}
	result.Chain.Close()
	mu.Lock()
	defer mu.Unlock()
	r.took(did[result.Index], nil)
}

func (r *PingResult) took(did pinged, err error) {
	if err == nil {
		r.MS, r.Health = max(1, did.took.Milliseconds()), did.health
		return
	}
	r.Error = err.Error()
	switch {
	case errors.Is(err, errChoked):
		r.Reason, r.Health = "choked", string(choked)
	case timedOut(err):
		r.Reason = "timeout"
	default:
		r.Reason = "other"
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
