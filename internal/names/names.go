// SPDX-License-Identifier: AGPL-3.0-or-later

// Package names looks up the names of the servers that ways go to. One
// lookup serves every way that asks for a name at once, and its answer
// serves them for a minute. The last public addresses a name had are
// kept, and stand in for a lookup that fails, that is slow, or that
// gives only addresses no server on the internet has (a censor's answer:
// in Iran, 10.10.34.x): a network whose name lookups falter still reaches
// a server it reached before.
package names

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/wire"
)

// Memory keeps a name's last good addresses between runs.
type Memory interface {
	RememberNames(host string, addrs []netip.Addr) error
	RecallNames(host string) []netip.Addr
}

const (
	// fresh is how long an answer serves; refused, how long a failed
	// lookup is not asked again for a name with no addresses known.
	fresh   = time.Minute
	refused = 5 * time.Second
	// patience is how long a lookup is waited for where the name's last
	// addresses are known; ask, how long a lookup may take at all.
	patience = 2 * time.Second
	ask      = 15 * time.Second
	// fallbackAfter is how long connecting to a name's first family of
	// addresses goes alone before the other is tried beside it (RFC 8305).
	fallbackAfter = 300 * time.Millisecond
	// sayEvery is how often it is told, for a name, that its last
	// addresses stand in.
	sayEvery = time.Minute
)

// Resolver looks names up. The zero value works, with no memory; a nil
// Resolver looks every name up afresh, as the system does.
type Resolver struct {
	Memory Memory
	Logger *slog.Logger
	// Ask looks a name up: the system's lookup, unless set (tests).
	Ask func(ctx context.Context, host string) ([]netip.Addr, error)

	mu      sync.Mutex
	answers map[string]answer
	flights map[string]*flight
	known   map[string][]netip.Addr // the last good addresses, as remembered
	said    map[string]time.Time
}

type answer struct {
	addrs []netip.Addr
	err   error
	at    time.Time
}

type flight struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

// Forget drops the answers held, not the last good addresses: on another
// network, names are asked again.
func (r *Resolver) Forget() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.answers = nil
	r.mu.Unlock()
}

// Lookup returns host's addresses: host itself if it is one.
func (r *Resolver) Lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if r == nil {
		return systemLookup(ctx, host)
	}
	key := strings.ToLower(host)
	now := time.Now()
	r.mu.Lock()
	if a, ok := r.answers[key]; ok {
		if a.err == nil && now.Sub(a.at) < fresh {
			r.mu.Unlock()
			return a.addrs, nil
		}
		if a.err != nil && now.Sub(a.at) < refused {
			r.mu.Unlock()
			if last := r.recall(key); len(last) > 0 {
				return last, nil
			}
			return nil, a.err
		}
	}
	f := r.flights[key]
	if f == nil {
		f = &flight{done: make(chan struct{})}
		if r.flights == nil {
			r.flights = map[string]*flight{}
		}
		r.flights[key] = f
		go r.fly(key, host, f)
	}
	r.mu.Unlock()

	last := r.recall(key)
	var wait <-chan time.Time
	if len(last) > 0 {
		t := time.NewTimer(patience)
		defer t.Stop()
		wait = t.C
	}
	select {
	case <-f.done:
		if f.err == nil && (len(last) == 0 || anyPublic(f.addrs)) {
			return f.addrs, nil
		}
		if len(last) > 0 {
			why := "it was looked up to addresses no server has"
			if f.err != nil {
				why = f.err.Error()
			}
			r.say(key, host, why)
			return last, nil
		}
		return nil, f.err
	case <-wait:
		r.say(key, host, "its lookup is slow")
		return last, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Last returns the last good addresses host is known to have had, asking nobody.
func (r *Resolver) Last(host string) []netip.Addr {
	if r == nil {
		return nil
	}
	return r.recall(strings.ToLower(host))
}

// Learned keeps addrs as host's last good addresses: what an answer gave that came
// another way than by looking it up here. One that is held is forgotten: it may be
// a censor's.
func (r *Resolver) Learned(host string, addrs []netip.Addr) {
	if r == nil {
		return
	}
	key := strings.ToLower(host)
	r.remember(key, addrs)
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.answers, key)
}

// fly looks host up for everyone who asks meanwhile.
func (r *Resolver) fly(key, host string, f *flight) {
	ctx, cancel := context.WithTimeout(context.Background(), ask)
	defer cancel()
	lookup := r.Ask
	if lookup == nil {
		lookup = systemLookup
	}
	f.addrs, f.err = lookup(ctx, host)
	if f.err == nil && len(f.addrs) == 0 {
		f.err = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	r.mu.Lock()
	delete(r.flights, key)
	if r.answers == nil {
		r.answers = map[string]answer{}
	}
	// A censor's answer is not held: the name is asked again.
	if f.err != nil || anyPublic(f.addrs) || len(r.known[key]) == 0 {
		r.answers[key] = answer{addrs: f.addrs, err: f.err, at: time.Now()}
	}
	r.mu.Unlock()
	close(f.done)
	if f.err == nil {
		r.remember(key, f.addrs)
	}
}

// recall returns the name's last good addresses.
func (r *Resolver) recall(key string) []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	if a, ok := r.known[key]; ok {
		return a
	}
	var a []netip.Addr
	if r.Memory != nil {
		a = r.Memory.RecallNames(key)
	}
	if r.known == nil {
		r.known = map[string][]netip.Addr{}
	}
	r.known[key] = a
	return a
}

// remember keeps the public ones of addrs as the name's last good
// addresses, where they are not those already.
func (r *Resolver) remember(key string, addrs []netip.Addr) {
	var good []netip.Addr
	for _, a := range addrs {
		if Public(a) {
			good = append(good, a)
		}
	}
	if len(good) == 0 {
		return
	}
	last := r.recall(key)
	if same(last, good) {
		return
	}
	r.mu.Lock()
	r.known[key] = good
	r.mu.Unlock()
	if r.Memory != nil {
		if err := r.Memory.RememberNames(key, good); err != nil && r.Logger != nil {
			r.Logger.Warn("a server's addresses could not be kept", "name", key, "err", err)
		}
	}
}

func (r *Resolver) say(key, host, why string) {
	r.mu.Lock()
	if r.said == nil {
		r.said = map[string]time.Time{}
	}
	if time.Since(r.said[key]) < sayEvery {
		r.mu.Unlock()
		return
	}
	r.said[key] = time.Now()
	r.mu.Unlock()
	if r.Logger != nil {
		r.Logger.Info("the server's name is reached at its last addresses", "name", host, "why", why)
	}
}

// Dial connects to address (host:port) over network, host looked up.
// Over TCP the name's first family of addresses is tried first and the
// other beside it after a moment, as a system's dialer does (RFC 8305);
// over UDP, its first address.
func (r *Resolver) Dial(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil || r == nil {
		return connected(ctx, network)(d.DialContext(ctx, network, address))
	}
	addrs, err := r.Lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	phase.Mark(ctx, phase.Name)
	if !strings.HasPrefix(network, "tcp") {
		return d.DialContext(ctx, network, net.JoinHostPort(addrs[0].String(), port))
	}
	var first, other []netip.Addr
	for _, a := range addrs {
		if a.Is4() == addrs[0].Is4() {
			first = append(first, a)
		} else {
			other = append(other, a)
		}
	}
	if len(other) == 0 {
		return connected(ctx, network)(dialEach(ctx, d, network, first, port))
	}
	return connected(ctx, network)(dialBoth(ctx, d, network, first, other, port))
}

// connected notes a TCP connection made, for the steps of a way's
// connecting (UDP makes none).
func connected(ctx context.Context, network string) func(net.Conn, error) (net.Conn, error) {
	return func(c net.Conn, err error) (net.Conn, error) {
		switch {
		case !strings.HasPrefix(network, "tcp"):
		case err == nil:
			phase.Mark(ctx, phase.Connect)
			wire.TCP(ctx, c)
		default:
			refusedAt(ctx, err)
		}
		return c, err
	}
}

// refusedAt notes for the steps of a way's connecting that one failed with err was refused,
// where it was: somebody answered it.
func refusedAt(ctx context.Context, err error) {
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) || strings.Contains(err.Error(), "refused") {
		phase.Heard(ctx, phase.Outside)
	}
}

// dialEach tries addrs in turn.
func dialEach(ctx context.Context, d *net.Dialer, network string, addrs []netip.Addr, port string) (net.Conn, error) {
	var first error
	for _, a := range addrs {
		c, err := d.DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		refusedAt(ctx, err)
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	if first == nil {
		first = errors.New("no address to connect to")
	}
	return nil, first
}

// dialBoth tries first, and other beside it after fallbackAfter or once
// first has failed; the first to connect is taken.
func dialBoth(ctx context.Context, d *net.Dialer, network string, first, other []netip.Addr, port string) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		c       net.Conn
		err     error
		primary bool
	}
	results := make(chan result, 2)
	start := func(addrs []netip.Addr, primary bool) {
		d := *d
		if !primary {
			d.LocalAddr = nil // a port that was asked for is the first ones'
		}
		go func() {
			c, err := dialEach(ctx, &d, network, addrs, port)
			results <- result{c, err, primary}
		}()
	}
	start(first, true)
	timer := time.NewTimer(fallbackAfter)
	defer timer.Stop()
	started, pending := false, 1
	var firstErr error
	for {
		select {
		case <-timer.C:
			if !started {
				start(other, false)
				started, pending = true, pending+1
			}
		case res := <-results:
			pending--
			if res.err == nil {
				// The other, if it connects too, is closed.
				go func(n int) {
					for range n {
						if late := <-results; late.c != nil {
							late.c.Close()
						}
					}
				}(pending)
				return res.c, nil
			}
			if firstErr == nil || res.primary {
				firstErr = res.err
			}
			if !started {
				start(other, false)
				started, pending = true, pending+1
			} else if pending == 0 {
				return nil, firstErr
			}
		}
	}
}

// Public tells whether a server on the internet may have a.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	return !cgnat.Contains(a)
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func anyPublic(addrs []netip.Addr) bool {
	for _, a := range addrs {
		if Public(a) {
			return true
		}
	}
	return false
}

func same(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap())
	}
	return out, nil
}
