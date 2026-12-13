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
	var inUse []string
	if st.State == StateConnected {
		connected = st.Profile
		for _, p := range profiles {
			if p.ID == connected {
				for _, c := range p.Chains {
					inUse = append(inUse, chain.Holds(e.cfg.Registry, c)...)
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
		return chain.Build(ctx, e.cfg.Registry, transport.Env{Logger: e.log}, p.Chains[i])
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
