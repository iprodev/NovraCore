// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundns"
)

// The tunnel's device takes IPv6 whatever the network under it has, as the server may reach what
// that network does not. What the rules send directly goes out on that network, though, and over
// IPv6 from one that has none it reaches nothing. An application would hear so at once, and use
// IPv4, were it not that a connection is taken here first where a rule goes by names, to see which
// it wants: one that tries IPv6 first, as many do, finds a site that takes its connection and then
// closes it. So a site that goes directly has no IPv6 address on such a network (inVain). An
// application may have one all the same, from the network the device was on before, which the system
// remembers it from, or from a resolver of its own: the site is reached at its IPv4 addresses then,
// by the name it is asked for (overIPv4).
//
// The server may have no IPv6 either, or some that leads nowhere, and what goes through the tunnel to
// an IPv6 address ends the same way. So where such an address is not reached, or not soon, the site's
// IPv4 addresses are tried beside it (dialSix); and it is looked whether the server reaches anything
// over IPv6 at all (lookForIPv6). Where it does not, sites that go through the tunnel have no IPv6
// address either.

// hasIPv6 is sockmark.HasIPv6 (a variable for tests).
var hasIPv6 = sockmark.HasIPv6

// ownIPv6 says whether the network the device is on has IPv6, for what goes beside the tunnel. The
// device may be on another a moment later, so the system is asked as often as for the network's
// resolvers (networkEvery).
type ownIPv6 struct {
	mu    sync.Mutex
	asked time.Time // the system was, by the clock on the wall
	has   bool
}

func (o *ownIPv6) now() bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if now := time.Now().Round(0); now.Sub(o.asked).Abs() >= networkEvery {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		o.asked, o.has = now, hasIPv6(ctx)
	}
	return o.has
}

// inVain reports whether an application would look for name in vain at addrs, IPv6 addresses it has:
// the rules send a connection to one of them directly, and the network the device is on has no IPv6;
// or through the tunnel, and the far end has none. An address on the local network is found whether
// there is IPv6 or not.
func (r *routed) inVain(name string, addrs []netip.Addr) bool {
	return slices.ContainsFunc(addrs, func(a netip.Addr) bool {
		if !sockmark.Global6(a) {
			return false
		}
		switch d := r.router.RouteNamed("tcp", transport.AddressFromAddrPort(netip.AddrPortFrom(a, 443)), name); d.Action {
		case router.Direct:
			return !r.six.now()
		case router.Tunnel:
			out := r.tunnel
			if d.Outbound != "" && d.Outbound != r.connected {
				out = r.others.up(d.Outbound)
			}
			return out != nil && out.six.missing()
		}
		return false
	})
}

// overIPv4 is where q, which the rules send directly to an IPv6 address, goes on a network without
// IPv6: to the IPv4 addresses of the site the application was seen to want there, each as the rules
// say of it. None where the network has IPv6, or where it was seen to want none.
func (r *routed) overIPv4(ctx context.Context, q router.Query) (to []router.Query) {
	if !r.toIPv6(q) || r.six.now() {
		return nil
	}
	return r.ipv4Of(ctx, q)
}

// toIPv6 reports whether q is what an application of the tunnel's device sends to an IPv6 address of
// the internet's.
func (r *routed) toIPv6(q router.Query) bool {
	ip, ok := q.Dst.IP()
	return ok && r.six != nil && sockmark.Global6(ip)
}

// ipv4Of is q at the IPv4 addresses of the site the application was seen to want; none where it was
// seen to want none.
func (r *routed) ipv4Of(ctx context.Context, q router.Query) (to []router.Query) {
	named, ok := byName(q)
	if !ok {
		return nil
	}
	addrs, _, err := (&lookups{clients: []carrierClient{r.own}}).ask(ctx, named.Dst.Host(), dnsmessage.TypeA)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		q.Dst = transport.AddressFromAddrPort(netip.AddrPortFrom(a, q.Dst.Port()))
		to = append(to, q)
	}
	return to
}

// deviceResolver asks the resolver of the tunnel's device, as an application does.
type deviceResolver struct{ dns *tundns.Resolver }

func (d deviceResolver) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	if response := d.dns.Exchange(ctx, query, false); response != nil {
		return response, 0, nil
	}
	return nil, 0, errors.New("no answer")
}

const (
	// sixWait is how long an IPv6 address is waited for through the tunnel before the IPv4 addresses
	// of the site are tried beside it: several times what reaching one takes on most lines.
	sixWait = 2 * time.Second
	// sixLook is how long looking for the far end's IPv6 may take, sixKnown for how long what it found
	// stands, and sixAgain how soon it is looked again where it found nothing out.
	sixLook  = 5 * time.Second
	sixKnown = 10 * time.Minute
	sixAgain = 30 * time.Second
)

// farIPv6 is what is known of the IPv6 of a chain's far end.
type farIPv6 struct {
	mu     sync.Mutex
	known  time.Time // since when; zero where nothing is
	none   bool      // it reaches nothing over IPv6
	looked time.Time // when it was looked last
	resets int
}

// missing reports whether the far end was found to reach nothing over IPv6.
func (f *farIPv6) missing() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.none && time.Since(f.known) < sixKnown
}

// found notes that the far end reaches something over IPv6, or nothing.
func (f *farIPv6) found(none bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.known, f.none = time.Now(), none
}

// reset forgets what is known: another far end takes the place of this one.
func (f *farIPv6) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.known, f.none, f.looked = time.Time{}, false, time.Time{}
	f.resets++
}

// Addresses on the internet that are always there, of the same resolvers over IPv6 and over IPv4.
var (
	alwaysOver6 = []string{"[2606:4700:4700::1111]:443", "[2001:4860:4860::8888]:443"}
	alwaysOver4 = []string{"1.1.1.1:443", "8.8.8.8:443"}
)

// lookForIPv6 looks whether the far end reaches anything over IPv6, unless that is known, or was looked
// for a moment ago. It does not where none of alwaysOver6 is reached, while one of alwaysOver4 is.
func (o *outbound) lookForIPv6(log *slog.Logger) {
	f := &o.six
	f.mu.Lock()
	defer f.mu.Unlock()
	streams, _ := o.current()
	lately := func(at time.Time, within time.Duration) bool { return !at.IsZero() && time.Since(at) < within }
	if streams == nil || lately(f.known, sixKnown) || lately(f.looked, sixAgain) {
		return
	}
	f.looked = time.Now()
	resets := f.resets
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), sixLook)
		defer cancel()
		reached := func(addrs []string) <-chan bool {
			one := make(chan bool, len(addrs))
			for _, text := range addrs {
				go func() {
					conn, err := streams.DialStream(ctx, transport.AddressFromAddrPort(netip.MustParseAddrPort(text)))
					if err == nil {
						conn.Close()
					}
					one <- err == nil || transport.CodeOf(err) == transport.DialConnectionRefused
				}()
			}
			some := make(chan bool, 1)
			go func() {
				for range addrs {
					if <-one {
						some <- true
						return
					}
				}
				some <- false
			}()
			return some
		}
		over4 := reached(alwaysOver4)
		six := <-reached(alwaysOver6)
		four := six || <-over4
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.resets != resets || !four {
			return
		}
		f.known, f.none = time.Now(), !six
		if !six {
			log.Info("the server reaches nothing over IPv6: sites that go through the tunnel are given without their IPv6 addresses")
		}
	}()
}

// errFarNoIPv6 is what an IPv6 address gets through the tunnel where the far end has no IPv6.
var errFarNoIPv6 = &transport.DialError{Code: transport.DialNetworkUnreachable, Err: errors.New("the server has no IPv6")}

// dialSix reaches q, an IPv6 address, through out. Where it is not reached, or not within sixWait, so
// are the IPv4 addresses of the site the application was seen to want there, each as the rules say of it.
func (r *routed) dialSix(ctx context.Context, out *outbound, q router.Query) (net.Conn, error) {
	over6 := func(ctx context.Context) (net.Conn, error) {
		if out.six.missing() {
			return nil, errFarNoIPv6
		}
		conn, err := out.DialStream(ctx, q.Dst)
		if err == nil || transport.CodeOf(err) == transport.DialConnectionRefused {
			out.six.found(false)
		}
		return conn, err
	}
	over4 := func(ctx context.Context) (net.Conn, error) {
		out.lookForIPv6(r.log)
		to := r.ipv4Of(ctx, q)
		if len(to) == 0 {
			return nil, errors.New("no IPv4 address is known for it")
		}
		return dialFirst(ctx, to, r.dialStream)
	}
	return dialBeside(ctx, sixWait, over6, over4)
}

// dialBeside opens a stream with first, and beside it with second once first has failed or taken as
// long as wait. The one that is there first is taken, and the other let go; where neither is, the
// fault is first's.
func dialBeside(ctx context.Context, wait time.Duration, first, second func(context.Context) (net.Conn, error)) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	type end struct {
		first bool
		conn  net.Conn
		err   error
	}
	ends := make(chan end, 2)
	run := func(isFirst bool, dial func(context.Context) (net.Conn, error)) {
		conn, err := dial(ctx)
		ends <- end{isFirst, conn, err}
	}
	go run(true, first)
	late := time.NewTimer(wait)
	defer late.Stop()
	var fault error
	for begun, under := 1, 1; under > 0; {
		select {
		case <-late.C:
		case e := <-ends:
			if under--; e.err == nil {
				cancel()
				if under > 0 {
					go func() {
						if e := <-ends; e.err == nil {
							e.conn.Close()
						}
					}()
				}
				return e.conn, nil
			}
			if e.first {
				fault = e.err
			}
		}
		if begun == 1 {
			begun, under = 2, under+1
			go run(false, second)
		}
	}
	cancel()
	return nil, fault
}
