// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/phase"
	nsession "github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
)

// How a subscription's page is fetched with no tunnel to fetch it through, as the
// first time there never is. A network may stop connections by the page's name as it
// does those of the ways through a CDN, and answer falsely where that is looked up.
// So the page is asked for as those ways begin (hellos.go): whole at first, and
// where that is stopped in the next of their forms, in their order, with their
// names, and by what was learned of the network, which is theirs and the pages'
// together. It is asked for where its name was looked up to, or, where no server on
// the internet can be there, where it last was (package names); and behind the CDN,
// or where it is not known whether it is, at addresses of the CDN that are known to
// work, or, there being too few, at others.
const (
	// pageLookup is how long the page's name is looked up before the page is asked
	// for without.
	pageLookup = 3 * time.Second
	// pageAlone is how long the first place it is asked for at is given to answer at
	// all, before it is asked for at the next.
	pageAlone = 1500 * time.Millisecond
	// pageAgain is how long a try but the first gets no further before the next is
	// begun beside it (stillFor for the first); and pageAsked, one that asked for the
	// page: a panel may take its time.
	pageAgain = time.Second
	pageAsked = 5 * time.Second
	// pageClean is how many of the CDN's addresses that are known to work the page is
	// asked for at. There are pageBeside besides its own at the least, and
	// pageInstead where that is not known.
	pageClean   = 3
	pageBeside  = 2
	pageInstead = 4
)

// FetchPage gets a subscription's page as FetchAsAgent does, but directly it goes
// as the ways through a CDN do. of are the ways the page gave before, whose servers
// may say how those begin.
func (e *Engine) FetchPage(ctx context.Context, raw, accept, agent string, of []config.Chain) (Fetched, error) {
	return e.fetchPage(ctx, raw, accept, agent, of, false)
}

// FetchPicture gets a picture that belongs to a subscription's page, of most bytes at the
// most, as FetchPage gets the page. It is many times as large as that, which came just before:
// where the connection was let through and the picture does not come whole, it is stopped for
// how much it is. It is then not asked for in another form, and nothing is learned from that.
func (e *Engine) FetchPicture(ctx context.Context, raw, agent string, of []config.Chain, most int64) ([]byte, error) {
	f, err := e.fetchPage(atMost(ctx, most), raw, "image/png", agent, of, true)
	return f.Body, err
}

func (e *Engine) fetchPage(ctx context.Context, raw, accept, agent string, of []config.Chain, picture bool) (Fetched, error) {
	return e.fetch(ctx, raw, accept, agent, func(ctx context.Context, u *url.URL, pin []byte) (Fetched, error) {
		if u.Scheme != "https" || pin != nil || net.ParseIP(u.Hostname()) != nil {
			return fetchWith(ctx, u.String(), accept, agent, &http.Transport{TLSClientConfig: pinnedTo(u.Hostname(), pin), DialContext: e.dialPlainly})
		}
		p := e.newPage(ctx, u, accept, agent, of)
		p.picture = picture
		return p.get(ctx)
	})
}

// dialPlainly makes a connection straight over the network, outside any tunnel.
func (e *Engine) dialPlainly(ctx context.Context, _, address string) (net.Conn, error) {
	return e.names.Dial(ctx, sockmark.Dialer(), "tcp", address)
}

// page is a subscription's page that is being fetched directly.
type page struct {
	e             *Engine
	url           *url.URL
	host          string
	accept, agent string
	picture       bool // that belongs to the page (FetchPicture)

	ways  transport.CDNWays // as they go on the network
	forms []string          // in the order they are tried in
	// own is where its name says that it is, zero where that is not known. behind:
	// that is at the CDN; near: on the local network, or the network says so falsely.
	own          transport.Address
	behind, near bool
	cdn          []transport.Address // where the CDN is reached besides

	mu      sync.Mutex
	reached []transport.Address // where TCP was made
	came    netip.Addr          // where the page was, the last time it was asked for
}

func (e *Engine) newPage(ctx context.Context, u *url.URL, accept, agent string, of []config.Chain) *page {
	p := &page{e: e, url: u, host: u.Hostname(), accept: accept, agent: agent}
	if ascii, err := idna.Lookup.ToASCII(p.host); err == nil {
		p.host = ascii
	}

	var clean []string
	p.ways, p.forms, clean = e.siteWays(of)
	if len(p.forms) == 0 {
		p.forms = []string{hellos.Whole}
	}

	port := cmp.Or(u.Port(), "443")
	at := func(host string) (transport.Address, bool) {
		a, err := transport.ParseAddress(net.JoinHostPort(host, port))
		return a, err == nil
	}
	lctx, cancel := context.WithTimeout(ctx, pageLookup)
	addrs, err := e.names.Lookup(lctx, p.host)
	cancel()
	if err != nil {
		e.log.Debug("a page's name could not be looked up: the page is looked for at the CDN", "err", err)
	} else {
		p.own, _ = at(p.host)
		p.near = !slices.ContainsFunc(addrs, onTheInternet)
		p.behind = slices.ContainsFunc(addrs, ofTheCDN)
	}
	for _, c := range clean {
		if host, _, err := net.SplitHostPort(c); err == nil {
			c = host // the port is that of a way
		}
		if a, ok := at(c); ok && len(p.cdn) < pageClean && !slices.Contains(p.cdn, a) {
			p.cdn = append(p.cdn, a)
		}
	}
	least := pageInstead
	if p.behind {
		least = pageBeside
	}
	if more := least - len(p.cdn); more > 0 {
		others, _ := cdnCandidates(pageRanges, more)
		for _, ip := range others {
			if a, ok := at(ip.String()); ok {
				p.cdn = append(p.cdn, a)
			}
		}
	}
	return p
}

// siteWays is how a site behind the CDN is reached on the network the device is on, by what the
// ways through the CDN were learned to do there: ways; the forms its first message goes in, the one
// that got through last first; and clean, the CDN's addresses that are known to work. It is as the
// user says, or the first server of the ways of that does.
func (e *Engine) siteWays(of []config.Chain) (ways transport.CDNWays, forms, clean []string) {
	network := e.networkNow()
	known := e.knownOn(network)
	e.hellos.mu.Lock()
	clean = slices.Clone(e.hellos.user.Clean)
	e.hellos.mu.Unlock()
	now, theirs := e.hellosGiven(network, "", hellos.Given{}), false
	for _, c := range of {
		if g := givenOf(c); !c.Old && !g.Empty() {
			n := e.hellosGiven(network, c.Peer(), g)
			clean = append(clean, n.Clean...)
			if !theirs {
				now, theirs = n, true
			}
		}
	}
	for _, form := range now.Forms {
		// Of its name encrypted it has no configuration.
		if form != hellos.ECH && sendsForm(form) && (form != hellos.Decoy || now.TTL > 0 || !known.Rests()) {
			forms = append(forms, form)
		}
	}
	if k := slices.Index(forms, known.Goes()); k > 0 {
		forms = slices.Insert(slices.Delete(forms, k, k+1), 0, known.Goes())
	}
	return transport.CDNWays{Network: network, Names: now.Names, TTL: now.TTL, Split: now.Split, Record: now.Record, Known: known}, forms, clean
}

// pageRanges are the CDN's addresses, and pageRoots the authorities that sign for
// pages, the system's if nil: variables for tests.
var (
	pageRanges = CloudflareRanges
	pageRoots  *x509.CertPool
)

// ofTheCDN reports whether a is one of the CDN's addresses.
func ofTheCDN(a netip.Addr) bool {
	return slices.ContainsFunc(pageRanges, func(r string) bool {
		p, err := netip.ParsePrefix(r)
		return err == nil && p.Contains(a.Unmap())
	})
}

// onTheInternet reports whether a server on the internet may have a.
func onTheInternet(a netip.Addr) bool {
	return ofTheCDN(a) || names.Public(a) && !slices.ContainsFunc(benchmarks, func(p netip.Prefix) bool { return p.Contains(a.Unmap()) })
}

// pageTry is one try of a page: in form, where its name says that it is, or, atCDN,
// at the CDN.
type pageTry struct {
	form  string
	atCDN bool

	steps       *phase.Phases // once begun
	first, over bool
}

// tries are those of the page, in their order. Behind the CDN there is one in each
// form. Elsewhere it is asked for as it always was, and then at the CDN, in case it is
// there and the network said otherwise; and in the other forms at each.
func (p *page) tries() []*pageTry {
	var own, cdn []*pageTry
	for _, f := range p.forms {
		own, cdn = append(own, &pageTry{form: f}), append(cdn, &pageTry{form: f, atCDN: true})
	}
	own[0].first, cdn[0].first = true, true
	switch {
	case p.behind || p.own.IsZero():
		return cdn
	case p.near:
		// Nothing on the way there stops it, or nothing is there.
		return append([]*pageTry{{form: hellos.Whole, first: true}}, cdn...)
	}
	return slices.Concat(own[:1], cdn[:1], own[1:], cdn[1:])
}

// get asks for the page in one try after another, the next begun once the network
// stopped one, or it gets no further; and returns what the first says that gets
// through.
func (p *page) get(ctx context.Context) (Fetched, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type outcome struct {
		*pageTry
		f   Fetched
		err error
	}
	tries := p.tries()
	outcomes := make(chan outcome, len(tries)) // room for each, so that none waits
	hopeless := map[bool]bool{}                // by atCDN: it is not the network that lets none through there
	// next is the first not begun that has a place to go to: where the page was not
	// asked for yet, or where TCP was made.
	next := func() *pageTry {
		for _, t := range tries {
			if t.steps == nil && !hopeless[t.atCDN] && (t.first || len(p.reachedAt(t.atCDN)) > 0) {
				return t
			}
		}
		return nil
	}
	var last *pageTry
	var failure error // of the first that failed
	running, due := 0, true
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		if due {
			if t := next(); t != nil {
				t.steps = phase.New()
				last, due = t, false
				running++
				go func() {
					f, err := p.try(phase.With(ctx, t.steps), t)
					outcomes <- outcome{t, f, err}
				}()
			}
		}
		if running == 0 {
			return Fetched{}, failure
		}
		select {
		case <-ctx.Done():
			return Fetched{}, cmp.Or(failure, ctx.Err())
		case <-tick.C:
			due = due || !(p.picture && last.asked()) && last.stands(last == tries[0])
		case o := <-outcomes:
			running--
			o.over = true
			var said *pageStatusError
			switch {
			case o.err == nil:
				p.got(o.pageTry, tries)
				return o.f, nil
			case errors.As(o.err, &said), errors.Is(o.err, ErrLarge), p.picture && o.asked():
				return Fetched{}, o.err
			}
			p.e.log.Debug("a page did not come", "form", o.form, "at the CDN", o.atCDN, "steps", o.steps.String(), "err", o.err)
			at := o.steps.Milliseconds()
			switch _, answered := at[phase.Answer]; {
			case at[phase.Connect] == 0 || !nsession.Stopped(o.err):
				hopeless[o.atCDN] = true
			case !answered || carrier.NotTLS(o.err):
				p.stopped(o.pageTry)
			}
			failure, due = cmp.Or(failure, o.err), true
		}
	}
}

// asked reports whether the page itself was asked for: a connection was made, and TLS on it.
func (t *pageTry) asked() bool {
	_, ok := t.steps.Milliseconds()[phase.Handshake]
	return ok
}

// stands reports whether the try gets no further, and the next is to begin beside it.
func (t *pageTry) stands(first bool) bool {
	at, took := t.steps.Milliseconds(), t.steps.Took()
	made, ok := at[phase.Connect]
	if !ok {
		return took >= pageAlone
	}
	last := 0
	for _, ms := range at {
		last = max(last, ms)
	}
	least := max(pageAgain, 4*time.Duration(made)*time.Millisecond)
	if first {
		least = max(least, stillFor)
	}
	if t.asked() {
		least = pageAsked
	}
	return took-time.Duration(last)*time.Millisecond >= least
}

// stopped notes that the network stopped t as it began: by the page's name, where
// that was to be seen.
func (p *page) stopped(t *pageTry) {
	if t.atCDN && !hellos.Hides(t.form) {
		p.ways.Known.Stopped()
	}
}

// got notes what is learned of the page having come by t.
func (p *page) got(t *pageTry, tries []*pageTry) {
	for _, o := range tries {
		if o.steps == nil || o.over || o == t {
			continue
		}
		if at := o.steps.Milliseconds(); at[phase.Connect] > 0 && at[phase.Answer] == 0 {
			p.stopped(o) // it stood still while this one came
		}
	}
	if t.atCDN {
		p.ways.Known.Went(t.form)
	}
	p.mu.Lock()
	came := p.came
	p.mu.Unlock()
	if t.atCDN && !p.behind && came.IsValid() {
		// Its name was looked up to somewhere else, or not at all.
		p.e.names.Learned(p.host, []netip.Addr{came})
	}
	p.e.log.Info("a subscription's page was fetched directly", "form", t.form, "at the CDN", t.atCDN)
}

// reachedAt is where TCP was made, at the CDN or at the page's own address.
func (p *page) reachedAt(cdn bool) []transport.Address {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(p.reached), func(a transport.Address) bool { return !p.behind && cdn == (a == p.own) })
}

// at is where t asks for the page, and whether everywhere at once: the first time
// there, in turn, and in the next forms where TCP was made then, the name being what
// is stopped.
func (p *page) at(t *pageTry) (list []transport.Address, together bool) {
	switch {
	case !t.first:
		list = p.reachedAt(t.atCDN)
		return list[:min(len(list), pageBeside)], true
	case !t.atCDN:
		return []transport.Address{p.own}, false
	case p.behind:
		list = append(list, p.own)
	}
	return append(list, p.cdn...), false
}

// try asks for the page as t says, and, behind a decoy that was let through and then
// stopped, behind another again; not for a picture, which may be stopped for how much it is.
func (p *page) try(ctx context.Context, t *pageTry) (Fetched, error) {
	for tries := 1; ; tries++ {
		f, shown, err := p.once(ctx, t)
		if err == nil || shown == "" || p.picture || ctx.Err() != nil || !nsession.Stopped(err) {
			return f, err
		}
		p.ways.NameFailed(shown)
		if !p.ways.Known.Left(p.ways.Names) || tries > len(p.ways.Names) {
			return Fetched{}, err
		}
	}
}

// once asks for the page, and says which name a decoy showed, if one did.
func (p *page) once(ctx context.Context, t *pageTry) (f Fetched, shown string, err error) {
	at, together := p.at(t)
	site := nsession.Site{
		Host: p.host, At: at, Together: together, Form: t.form, Fingerprint: carrier.FingerprintChrome,
		Ways: func() transport.CDNWays { return p.ways }, Below: pageDialer{p}, Logger: p.e.log, Roots: pageRoots,
	}
	if !t.atCDN {
		site.Fingerprint = carrier.FingerprintGo // as it always was
	}
	var mu sync.Mutex
	tr := &http.Transport{
		DialContext: p.e.dialPlainly,
		DialTLSContext: func(_ context.Context, _, address string) (net.Conn, error) {
			a, err := transport.ParseAddress(address)
			if err != nil {
				return nil, err
			}
			site, here := site, strings.EqualFold(a.Host(), p.host) && a.Port() == at[0].Port()
			if !here {
				// The page says that it is elsewhere.
				site.Host, site.At = a.Host(), []transport.Address{a}
			}
			conn, err := site.Dial(ctx)
			if err != nil {
				return nil, err // of each address
			}
			mu.Lock()
			shown = nsession.ShownOn(conn)
			mu.Unlock()
			if to, err := netip.ParseAddrPort(conn.RemoteAddr().String()); err == nil && here {
				p.mu.Lock()
				p.came = to.Addr().Unmap()
				p.mu.Unlock()
			}
			return conn, nil
		},
	}
	f, err = fetchWith(ctx, p.url.String(), p.accept, p.agent, tr)
	mu.Lock()
	defer mu.Unlock()
	return f, shown, err
}

// pageDialer makes a page's connections, and notes where TCP was made.
type pageDialer struct{ p *page }

func (d pageDialer) DialStream(ctx context.Context, at transport.Address) (net.Conn, error) {
	conn, err := d.p.e.dialPlainly(ctx, "tcp", at.String())
	if err != nil {
		return nil, err
	}
	d.p.mu.Lock()
	defer d.p.mu.Unlock()
	if !slices.Contains(d.p.reached, at) {
		d.p.reached = append(d.p.reached, at)
	}
	return conn, nil
}
