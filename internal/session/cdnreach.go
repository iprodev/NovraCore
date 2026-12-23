// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/phase"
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
	// ech: the name is asked for encrypted; web: the host's web stack makes
	// the connections, which says nothing of its steps. For the log alone.
	ech, web bool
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

// errAnotherAnswered is why the tries of the CDN's other addresses are
// called off once one answered.
var errAnotherAnswered = errors.New("another address answered")

// say says in the log how far a try of the address at got, by the steps
// it went through (phase), and how it ended: where a network stops a way
// through a CDN, whether by the address, by the hello or by what follows,
// is seen address by address.
func (p cdnPlaces) say(ctx context.Context, log *slog.Logger, at transport.Address, steps map[string]int, took time.Duration, err error) {
	attrs := []any{"address", at.String(), "name", p.host, "ech", p.ech, "far", p.far(steps, err)}
	if p.udp {
		attrs = append(attrs, "over", "UDP")
	}
	for _, s := range []struct{ step, as string }{{phase.Connect, "tcp"}, {phase.Answer, "answer"}, {phase.Handshake, "handshake"}} {
		if ms, ok := steps[s.step]; ok {
			attrs = append(attrs, s.as, (time.Duration(ms) * time.Millisecond).String())
		}
	}
	attrs = append(attrs, "took", took.Round(time.Millisecond).String())
	switch {
	case err == nil:
	case errors.Is(context.Cause(ctx), errAnotherAnswered):
		attrs = append(attrs, "ended", "another address answered")
	case errors.Is(ctx.Err(), context.Canceled):
		attrs = append(attrs, "ended", "called off")
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		attrs = append(attrs, "ended", "out of time")
	default:
		attrs = append(attrs, "err", err)
	}
	log.Debug("an address of the CDN was tried", attrs...)
}

// far says how far a try got.
func (p cdnPlaces) far(steps map[string]int, err error) string {
	done := func(step string) bool { _, ok := steps[step]; return ok }
	cut := errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
	switch {
	case err == nil:
		return "it answered"
	case errors.Is(err, carrier.ErrECHRejected):
		return "it answered, and refused the encrypted name"
	case done(phase.Handshake):
		return "the handshake was made, and what followed failed"
	case done(phase.Answer) && cut:
		return "the hello was answered, then the connection was cut"
	case done(phase.Answer):
		return "the hello was answered, but the handshake did not end"
	case p.web:
		return "no answer (the device's web stack asked)"
	case p.udp:
		return "the hello was sent, with no answer"
	case done(phase.Connect) && cut:
		return "TCP was made, and it was cut at the hello"
	case done(phase.Connect):
		return "TCP was made and the hello sent, with no answer"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "TCP was refused"
	}
	return "TCP was not made"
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
	// Each try is said in the log with how far it got.
	said := func(ctx context.Context, at transport.Address) (T, error) {
		if p.host == "" {
			return try(ctx, at)
		}
		start := time.Now()
		ctx, steps := phase.Branch(ctx)
		made, err := try(ctx, at)
		p.say(ctx, log, at, steps.Milliseconds(), time.Since(start), err)
		return made, err
	}
	if len(list) == 1 {
		return said(ctx, list[0])
	}
	stagger := min(cdnStagger, cdnSpread/time.Duration(len(list)))
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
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
					made, err := said(ctx, at)
					results <- result{made, at, err}
				}()
				next.Reset(stagger)
			}
		case r := <-results:
			if r.err == nil {
				cancel(errAnotherAnswered)
				drain(started - failed - 1)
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
