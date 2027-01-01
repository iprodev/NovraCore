// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
)

// cdnPlaces are where a CDN is reached for a name it serves the server
// under.
type cdnPlaces struct {
	host    string
	server  transport.Address
	servers []transport.Address      // the link's other addresses
	own     func() transport.CDNWays // whose addresses go before them (transport.Env's CDN)
	only    bool                     // server alone
	// six, if set, returns the server's IPv6 addresses, where the device has
	// IPv6 (cdnSix): they are tried ahead of its others.
	six func(context.Context) []transport.Address
	// udp: over HTTP/3. An address that answers over TCP says nothing of
	// UDP, nor the other way about.
	udp bool
	// ech: the name is asked for encrypted. For the log alone.
	ech bool
	// list, if given, are all there are, in their order, but for the one that
	// answered last; together, that they are tried all at once.
	list     []transport.Address
	together bool
}

// newCDNPlaces reads the addresses more in servers, each alone or with its
// port.
func newCDNPlaces(host string, server transport.Address, servers []string, own func() transport.CDNWays) (cdnPlaces, error) {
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
// HTTP/3) and the network, the address of it over which the server itself last
// answered: tried first next time. A CDN makes TLS for a name at many an address
// that does not pass on what comes for it.
var cdnGood sync.Map

// goodAt is an address in cdnGood. afterSix: one over IPv6 was tried before it,
// and did not answer as soon.
type goodAt struct {
	at       transport.Address
	afterSix bool
	// takes is how long a connection to it takes to be made, as a rule, and answered when
	// the server last did there.
	takes    time.Duration
	answered time.Time
}

// noting is held while what cdnGood has is changed.
var noting sync.Mutex

// cdnNot is, by the same and the address, when one last answered that it does not
// pass on what comes for the name: it goes behind the others for cdnNotFor.
var cdnNot sync.Map

type notAt struct {
	key string
	at  transport.Address
}

const cdnNotFor = 6 * time.Hour

// cdnStagger is how long an address is given alone before the next is
// tried beside it; cdnSpread, within how long all are under way, however
// many there are.
var (
	cdnStagger = 1200 * time.Millisecond
	cdnSpread  = 6 * time.Second
)

// What is begun beside the address that answered last is let go as soon as that does. Where it
// answered within goodFor, one connection that is not made there, of many that are, says nothing
// of it, and it stays the first; and the others are begun cdnStagger apart, however many there
// are: a line that stands still for a moment would have all of them tried in that. And where a
// short connection is made (asShort) there are many, one after another: so it has twice as long
// alone as it takes as a rule, and aloneMore, which on a slow line is some seconds; from
// aloneLeast to aloneMost.
const (
	aloneMore  = 300 * time.Millisecond
	aloneLeast = time.Second
	aloneMost  = 4 * time.Second
	goodFor    = 5 * time.Second
)

func (g goodAt) alone() time.Duration {
	return min(max(2*g.takes+aloneMore, aloneLeast), aloneMost)
}

// goodLeft is for how long yet the address at, kept under key, is one that answered within
// goodFor; 0, it is not.
func goodLeft(key string, at transport.Address) time.Duration {
	v, ok := cdnGood.Load(key)
	if !ok || v.(goodAt).at != at {
		return 0
	}
	return max(goodFor-time.Since(v.(goodAt).answered), 0)
}

// A network that cuts a connection for the name in its first message says so at once, and one such
// word in so many is lost. Where most of the addresses were cut so, one that hears nothing for
// unheardFor, or for four times as long as any of those took, was cut as well: once each had its
// turn it is waited for no longer.
const unheardFor = 3 * time.Second

// cdnAt is where a connection to a CDN was made, as cdnGood has it.
type cdnAt struct {
	key string // "": there is no other
	goodAt
}

// answered notes that the server itself answered there.
func (c cdnAt) answered() {
	if c.key == "" {
		return
	}
	good := c.goodAt
	good.answered = time.Now()
	noting.Lock()
	defer noting.Unlock()
	if v, ok := cdnGood.Load(c.key); ok && v.(goodAt).at == c.at {
		was := v.(goodAt).takes
		good.takes = was + (good.takes-was)/4
	}
	cdnGood.Store(c.key, good)
	cdnNot.Delete(notAt{c.key, c.at})
}

// failed notes that the server did not: it is not tried first any more, unless it answered
// another there a moment ago (goodFor); and refuses, that the CDN said that it does not pass
// on what comes for the name there.
func (c cdnAt) failed(refuses bool) {
	if c.key == "" {
		return
	}
	noting.Lock()
	defer noting.Unlock()
	if v, ok := cdnGood.Load(c.key); ok && v.(goodAt).at == c.at && (refuses || time.Since(v.(goodAt).answered) >= goodFor) {
		cdnGood.Delete(c.key)
	}
	if refuses {
		cdnNot.Store(notAt{c.key, c.at}, time.Now())
	}
}

// key is what the address that answers on network is kept under in cdnGood.
func (p cdnPlaces) key(network string) string {
	k := p.host
	if p.udp {
		k += "/udp"
	}
	if network != "" {
		k += " " + network
	}
	return k
}

// isSix reports whether a is an IPv6 address.
func isSix(a transport.Address) bool {
	ip, ok := a.IP()
	return ok && ip.Unmap().Is6()
}

// addresses are where the CDN is tried, in turn: the one that answered last on
// the network, the user's own, the server's over IPv6, those the server gives
// for the network, the link's, and the server's name; and behind them those that
// said lately that they are not for it (cdnNot). One over IPv4 that
// answered last does not go ahead of IPv6 that was not tried since. key is what
// the one that answers is kept under.
func (p cdnPlaces) addresses(ctx context.Context) (list []transport.Address, key string) {
	if p.only {
		return []transport.Address{p.server}, p.key("")
	}
	list, key = p.inTurn(ctx)
	now := time.Now()
	not := func(at transport.Address) bool {
		since, ok := cdnNot.Load(notAt{key, at})
		return ok && now.Sub(since.(time.Time)) < cdnNotFor
	}
	slices.SortStableFunc(list, func(a, b transport.Address) int {
		switch na, nb := not(a), not(b); {
		case na == nb:
			return 0
		case nb:
			return -1
		}
		return 1
	})
	return list, key
}

// inTurn is addresses but for what cdnNot has.
func (p cdnPlaces) inTurn(ctx context.Context) (list []transport.Address, key string) {
	seen := map[string]bool{}
	add := func(more ...transport.Address) {
		for _, a := range more {
			if k := a.String(); !seen[k] {
				seen[k] = true
				list = append(list, a)
			}
		}
	}
	read := func(from []string) (out []transport.Address) {
		for _, a := range from {
			if at, err := cdnAddress(a, p.server.Port()); err == nil {
				out = append(out, at)
			}
		}
		return out
	}
	var ways transport.CDNWays
	if p.own != nil {
		ways = p.own()
	}
	key = p.key(ways.Network)
	if len(p.list) > 0 {
		// What the ways found may be at another port.
		key += " :" + strconv.Itoa(int(p.list[0].Port()))
		if v, ok := cdnGood.Load(key); ok {
			add(v.(goodAt).at)
		}
		add(p.list...)
		return list, key
	}
	var six []transport.Address
	if p.six != nil {
		six = p.six(ctx)
	}
	own := read(ways.Own)
	if v, ok := cdnGood.Load(key); ok {
		if good := v.(goodAt); len(six) == 0 || good.afterSix || isSix(good.at) || slices.Contains(own, good.at) {
			add(good.at)
		}
	}
	add(own...)
	add(six...)
	if v, ok := cdnGood.Load(key); ok {
		add(v.(goodAt).at)
	}
	add(read(ways.Clean)...)
	add(p.servers...)
	add(p.server)
	return list, key
}

// errAnotherAnswered is why the tries of the CDN's other addresses are
// called off once one answered.
var errAnotherAnswered = errors.New("another address answered")

// errUnheard is why the tries of the last addresses are called off once most of the others were
// cut.
var errUnheard = errors.New("most addresses were cut at the hello, and nothing was heard of the others")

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
	case errors.Is(context.Cause(ctx), errUnheard):
		attrs = append(attrs, "ended", "most of the others were cut")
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
	cut := cut(err)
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
// many, so that all are under way within cdnSpread, but for where the first answered a moment
// ago, goodFor) before the next is tried beside it, the first that is made taken, and its address
// returned, for what comes of it to be noted (cdnAt). For a short connection the one
// that answered last has longer alone (goodAt.alone). What the others make after all is
// given to letGo. The context try is given ends once one is taken: what it makes must
// outlive it.
func reachCDN[T any](ctx context.Context, p cdnPlaces, log *slog.Logger, try func(context.Context, transport.Address) (T, error), letGo func(T)) (T, cdnAt, error) {
	var none T
	list, key := p.addresses(ctx)
	// Each try is said in the log with how far it got, by its steps, which ctx carries.
	said := func(ctx context.Context, steps *phase.Phases, at transport.Address) (T, error) {
		start := time.Now()
		made, err := try(ctx, at)
		if p.host != "" {
			p.say(ctx, log, at, steps.Milliseconds(), time.Since(start), err)
		}
		return made, err
	}
	if len(list) == 1 {
		ctx, steps := phase.Branch(ctx)
		made, err := said(ctx, steps, list[0])
		return made, cdnAt{}, err
	}
	stagger := min(cdnStagger, cdnSpread/time.Duration(len(list)))
	// apart is in how long the next is tried beside those that are.
	apart := func() time.Duration {
		switch left := goodLeft(key, list[0]); {
		case p.together:
			return 0
		case left > 0:
			return min(cdnStagger, left+stagger)
		}
		return stagger
	}
	alone := apart()
	if v, ok := cdnGood.Load(key); ok && v.(goodAt).at == list[0] && shortOf(ctx) != nil {
		alone = max(alone, v.(goodAt).alone())
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	type result struct {
		made T
		n    int // whose, in list
		took time.Duration
		err  error
	}
	results := make(chan result, len(list))
	started, failed := 0, 0
	// under are the steps of those under way; cuts, how many were cut at the hello, which took
	// slowest at the longest; and unheard is due once the rest are waited for no longer.
	under, cuts, slowest := make([]*phase.Phases, len(list)), 0, time.Duration(0)
	unheard := time.NewTimer(time.Hour)
	defer unheard.Stop()
	waits := func() (left time.Duration, till bool) {
		if started < len(list) || 2*cuts < len(list) {
			return time.Hour, false
		}
		for _, steps := range under {
			switch {
			case steps == nil:
			case steps.Done(phase.Answer):
				return time.Hour, false
			default:
				left = max(left, max(unheardFor, 4*slowest)-steps.Still())
			}
		}
		return left, true
	}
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
		left, _ := waits()
		unheard.Reset(left)
		select {
		case <-next.C:
			if started < len(list) {
				n := started
				ctx, steps := phase.Branch(ctx)
				under[n] = steps
				started++
				go func() {
					began := time.Now()
					made, err := said(ctx, steps, list[n])
					results <- result{made, n, time.Since(began), err}
				}()
				if next.Reset(apart()); started == 1 {
					next.Reset(alone)
				}
			}
		case r := <-results:
			at := list[r.n]
			if r.err == nil {
				cancel(errAnotherAnswered)
				drain(started - failed - 1)
				return r.made, cdnAt{key, goodAt{at: at, afterSix: !isSix(at) && slices.ContainsFunc(list[:started], isSix), takes: r.took}}, nil
			}
			if steps := under[r.n]; cut(r.err) && steps.Done(phase.Connect) && (!steps.Done(phase.Answer) || carrier.NotTLS(r.err)) {
				cuts, slowest = cuts+1, max(slowest, r.took)
			}
			under[r.n] = nil
			failed++
			errs = append(errs, r.err)
			if ctx.Err() == nil {
				cdnAt{key, goodAt{at: at}}.failed(false)
			}
			if failed == len(list) {
				if ctx.Err() != nil {
					return none, cdnAt{}, ctx.Err()
				}
				return none, cdnAt{}, logsum.Join(errs...)
			}
			if failed == started && started < len(list) {
				// None is on its way: the next at once.
				next.Reset(0)
			}
		case <-unheard.C:
			if left, till := waits(); !till || left > 0 || ctx.Err() != nil {
				continue
			}
			for n, steps := range under {
				if steps != nil {
					cdnAt{key, goodAt{at: list[n]}}.failed(false)
				}
			}
			cancel(errUnheard)
			drain(started - failed)
			return none, cdnAt{}, logsum.Join(append(errs, errUnheard)...)
		case <-ctx.Done():
			drain(started - failed)
			return none, cdnAt{}, ctx.Err()
		}
	}
}
