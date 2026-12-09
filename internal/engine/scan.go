// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/scan"
)

// ScanUpdate tells how a search for resolvers asked for with Scan goes.
type ScanUpdate struct {
	// Profile and Chain are what is searched for.
	Profile string `json:"profile"`
	Chain   int    `json:"chain"`
	// State is "searching", then "done", "cancelled" or "failed".
	State string `json:"state"`
	// Done of Total candidates have been tried; a search that has found
	// enough ends before it has tried them all.
	Done  int `json:"done"`
	Total int `json:"total"`
	// Found are the resolvers found so far that carry the tunnel, the
	// fastest first once the search is over.
	Found []FoundResolver `json:"found"`
	Error string          `json:"error,omitempty"`
}

// FoundResolver is a resolver a search found.
type FoundResolver struct {
	Resolver string `json:"resolver"`
	RTTMS    int64  `json:"rtt_ms"`
}

// ScanOptions say what to search for.
type ScanOptions struct {
	// Chain is the index of the chain to search resolvers for; -1 means
	// the first that runs over DNS.
	Chain int
	// Want is how many resolvers are enough; zero means 8.
	Want int
	// Done, if set, is called with what was found once the search is
	// over and found something, before the last update is published.
	Done func(chain int, found []string)
}

// Errors of Scan.
var (
	// ErrScanning is returned while another search runs.
	ErrScanning = errors.New("engine: a search for resolvers is already running")
	// ErrNoDNS is returned for a chain, or a profile, with no DNS tunnel.
	ErrNoDNS = errors.New("engine: no chain of the profile runs over DNS")
)

const (
	// scanTimeout bounds a search asked for with Scan.
	scanTimeout = 2 * time.Minute
	// scanEvery is the least time between two updates of a search's
	// progress; its end is always told.
	scanEvery = 300 * time.Millisecond
)

// scanning is the search under way, if one is.
type scanning struct {
	mu     sync.Mutex
	cancel context.CancelFunc
}

// Scan starts a search for resolvers that carry a chain's DNS tunnel:
// among the chain's own resolvers, then those of the lists the settings
// name. Subscribers are told how it goes (Update.Scan), and what it finds
// is remembered for the network the device is on, so that the chain starts
// from it there. One search runs at a time.
func (e *Engine) Scan(p config.Profile, s config.Settings, o ScanOptions) error {
	index, t, err := dnsChain(p, o.Chain)
	if err != nil {
		return err
	}
	lists := s.Discovery.Lists
	if len(lists) == 0 {
		lists = config.DiscoveryLists
	}
	// The chain's own first, which the search also tells about, then
	// the lists'.
	candidates, err := discover.Candidates(append([]string{discover.ListOwn}, lists...), e.systemResolvers, nil, t.Resolvers...)
	if err != nil {
		return err
	}

	e.scan.mu.Lock()
	if e.scan.cancel != nil {
		e.scan.mu.Unlock()
		return ErrScanning
	}
	ctx, cancel := context.WithTimeout(context.Background(), scanTimeout)
	e.scan.cancel = cancel
	e.scan.mu.Unlock()

	want := o.Want
	if want <= 0 {
		want = 8
	}
	update := ScanUpdate{Profile: p.ID, Chain: index, State: "searching", Total: len(candidates), Found: []FoundResolver{}}
	e.hub.publish(Update{Scan: &update})
	go func() {
		defer func() {
			e.scan.mu.Lock()
			e.scan.cancel = nil
			e.scan.mu.Unlock()
			cancel()
		}()
		last, tried := time.Now(), 0
		found := discover.Find(ctx, t, candidates, discover.Options{Want: want, Progress: func(done, total int, found []scan.Result) {
			tried = done
			if time.Since(last) < scanEvery {
				return
			}
			last = time.Now()
			u := ScanUpdate{Profile: p.ID, Chain: index, State: "searching", Done: done, Total: total, Found: foundOf(found)}
			e.hub.publish(Update{Scan: &u})
		}})
		end := ScanUpdate{Profile: p.ID, Chain: index, State: "done", Done: tried, Total: len(candidates), Found: foundOf(found)}
		switch {
		case errors.Is(ctx.Err(), context.Canceled):
			end.State = "cancelled"
		case len(found) == 0:
			end.State, end.Error = "failed", "no resolver was found that carries the tunnel: its server may be down, or its zone blocked"
		}
		if len(found) > 0 {
			resolvers := discover.Strings(found)
			network := ""
			if e.cfg.Network != nil {
				network = e.cfg.Network()
			}
			if m := e.resolverMemory(); m != nil {
				if err := m.RememberResolvers(p.ID, network, p.Chains[index].Digest(), resolvers); err != nil {
					e.log.Debug("the resolvers found could not be noted", "err", err)
				}
			}
			if o.Done != nil {
				o.Done(index, resolvers)
			}
		}
		e.hub.publish(Update{Scan: &end})
	}()
	return nil
}

// CancelScan calls the search under way off, and reports whether there
// was one.
func (e *Engine) CancelScan() bool {
	e.scan.mu.Lock()
	defer e.scan.mu.Unlock()
	if e.scan.cancel == nil {
		return false
	}
	e.scan.cancel()
	return true
}

// dnsChain returns the chain of a profile a search is for: the one asked
// for, or with index -1 the first that runs over DNS.
func dnsChain(p config.Profile, index int) (int, discover.Tunnel, error) {
	if index >= len(p.Chains) || index < -1 {
		return 0, discover.Tunnel{}, ErrNoDNS
	}
	for i, c := range p.Chains {
		if index >= 0 && i != index {
			continue
		}
		t, err := discover.TunnelOf(c)
		if err == nil {
			return i, t, nil
		}
		if !errors.Is(err, discover.ErrNoTunnel) {
			return 0, discover.Tunnel{}, err
		}
	}
	return 0, discover.Tunnel{}, ErrNoDNS
}

func foundOf(results []scan.Result) []FoundResolver {
	out := make([]FoundResolver, 0, len(results))
	for _, r := range results {
		out = append(out, FoundResolver{Resolver: r.Resolver.String(), RTTMS: r.RTT.Milliseconds()})
	}
	return out
}
