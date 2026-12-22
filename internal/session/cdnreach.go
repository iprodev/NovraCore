// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// cdnPlaces are where a CDN is reached for a name it serves the server
// under.
type cdnPlaces struct {
	host    string
	server  transport.Address
	servers []transport.Address // the link's other addresses
	own     func() []string     // the user's (transport.Env's CDN)
	only    bool                // server alone
	// udp: over HTTP/3. An address that answers over TCP says nothing of
	// UDP, nor the other way about.
	udp bool
}

// newCDNPlaces reads the addresses more in servers, each alone or with its
// port.
func newCDNPlaces(host string, server transport.Address, servers []string, own func() []string) (cdnPlaces, error) {
	p := cdnPlaces{host: host, server: server, own: own}
	for _, a := range servers {
		at, err := cdnAddress(a, server.Port())
		if err != nil {
			return cdnPlaces{}, err
		}
		p.servers = append(p.servers, at)
	}
	return p, nil
}

// cdnAddress reads an address of the CDN: an IP alone (port given), or
// with its port.
func cdnAddress(a string, port uint16) (transport.Address, error) {
	if _, _, err := net.SplitHostPort(a); err != nil {
		a = net.JoinHostPort(a, strconv.Itoa(int(port)))
	}
	at, err := transport.ParseAddress(a)
	if err != nil {
		return transport.Address{}, err
	}
	if _, ok := at.IP(); !ok {
		return transport.Address{}, fmt.Errorf("%q is not an IP address", a)
	}
	return at, nil
}

// cdnGood is, by the name a CDN serves a server under (and /udp for
// HTTP/3), the address of it that last answered: tried first next time.
var cdnGood sync.Map

// cdnStagger is how long an address is given alone before the next is
// tried beside it; cdnSpread, within how long all are under way, however
// many there are.
var (
	cdnStagger = 1200 * time.Millisecond
	cdnSpread  = 6 * time.Second
)

// key is what the address that answers is kept under in cdnGood.
func (p cdnPlaces) key() string {
	if p.udp {
		return p.host + "/udp"
	}
	return p.host
}

// addresses are where the CDN is tried, in turn: the one that answered
// last, the user's own, the link's, and the server's name.
func (p cdnPlaces) addresses() []transport.Address {
	if p.only {
		return []transport.Address{p.server}
	}
	var list []transport.Address
	seen := map[string]bool{}
	add := func(a transport.Address) {
		if k := a.String(); !seen[k] {
			seen[k] = true
			list = append(list, a)
		}
	}
	if v, ok := cdnGood.Load(p.key()); ok {
		add(v.(transport.Address))
	}
	if p.own != nil {
		for _, a := range p.own() {
			if at, err := cdnAddress(a, p.server.Port()); err == nil {
				add(at)
			}
		}
	}
	for _, a := range p.servers {
		add(a)
	}
	add(p.server)
	return list
}

// reachCDN makes a connection to the CDN with try, at one of its
// addresses: each is given a while alone (cdnStagger, less when there are
// many, so that all are under way within cdnSpread) before the next is
// tried beside it, the first that is made taken, and its address
// remembered. What the others make after all is given to letGo. The
// context try is given ends once one is taken: what it makes must outlive
// it.
func reachCDN[T any](ctx context.Context, p cdnPlaces, log *slog.Logger, try func(context.Context, transport.Address) (T, error), letGo func(T)) (T, error) {
	var none T
	list := p.addresses()
	if len(list) == 1 {
		return try(ctx, list[0])
	}
	stagger := min(cdnStagger, cdnSpread/time.Duration(len(list)))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		made T
		at   transport.Address
		err  error
	}
	results := make(chan result, len(list))
	started, failed := 0, 0
	// The others that finish anyway are let go.
	drain := func(left int) {
		go func() {
			for range left {
				if o := <-results; o.err == nil {
					letGo(o.made)
				}
			}
		}()
	}
	var errs []error
	next := time.NewTimer(0)
	defer next.Stop()
	for {
		select {
		case <-next.C:
			if started < len(list) {
				at := list[started]
				started++
				go func() {
					made, err := try(ctx, at)
					results <- result{made, at, err}
				}()
				next.Reset(stagger)
			}
		case r := <-results:
			if r.err == nil {
				cancel()
				drain(started - failed - 1)
				if r.at != p.server {
					log.Debug("the CDN answered at another of its addresses", "address", r.at.String())
				}
				cdnGood.Store(p.key(), r.at)
				return r.made, nil
			}
			failed++
			errs = append(errs, r.err)
			if failed == len(list) {
				if ctx.Err() != nil {
					return none, ctx.Err()
				}
				return none, errors.Join(errs...)
			}
			if failed == started && started < len(list) {
				// None is on its way: the next at once.
				next.Reset(0)
			}
		case <-ctx.Done():
			drain(started - failed)
			return none, ctx.Err()
		}
	}
}
