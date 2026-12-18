// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"container/list"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/iprodev/novracore/internal/carrier"
)

// How a cover site is chosen among several (Cover.Rotate).
const (
	// RotateName: each name the server is reached by keeps one site.
	RotateName = "name"
	// RotateDays: each name's site changes every Cover.Days days.
	RotateDays = "days"
	// RotateVisit: each visitor gets one site, for an hour, so that a
	// page and what it loads come from the same site.
	RotateVisit = "visit"
)

const (
	maxCoverSites = 20
	// coverDays is how often a name's site changes when Days is not given.
	coverDays = 7
	// coverFresh is how long a page fetched is shown before it is fetched
	// again; coverStale, how long it is shown still if the site does not
	// answer.
	coverFresh = 6 * time.Hour
	coverStale = 7 * 24 * time.Hour
	// coverOriginFor is how long where a site leads (its redirects) is
	// kept; a site that could not be reached is tried again sooner.
	coverOriginFor    = 24 * time.Hour
	coverOriginRetry  = 5 * time.Minute
	coverVisitFor     = time.Hour
	coverTimeout      = 15 * time.Second
	coverEntryMax     = 2 << 20  // a page kept
	coverCacheMax     = 64 << 20 // every page kept
	coverRewriteMax   = 8 << 20  // a page whose addresses are changed to ours
	coverAskMax       = 1 << 20  // what a visitor may send
	coverWarnEvery    = 10 * time.Minute
	coverUserAgent    = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	coverResolveLimit = 64 << 10
)

// Cover is what the server shows to whoever is not a user on the ways
// that speak HTTP (TLS, CDN, XHTTP) and have no decoy of their own: the
// web sites here, fetched and shown as if they were the server's own; a
// page of the server's own if there are none. The sites should be ones
// the owner may show: their own, or with leave.
type Cover struct {
	// Sites are the sites' addresses, https://host (or http://host),
	// with a port if not the usual.
	Sites []string `json:"sites,omitempty"`
	// Rotate is how one of several sites is chosen: RotateName (if not
	// given), RotateDays or RotateVisit.
	Rotate string `json:"rotate,omitempty"`
	// Days is how often a name's site changes with RotateDays: 1 to 365,
	// 7 if not given.
	Days int `json:"days,omitempty"`
}

// Validate checks c; nil is no cover.
func (c *Cover) Validate() error {
	if c == nil {
		return nil
	}
	if len(c.Sites) > maxCoverSites {
		return fmt.Errorf("cover: %d sites; at most %d", len(c.Sites), maxCoverSites)
	}
	seen := map[string]bool{}
	for _, s := range c.Sites {
		n, err := coverSite(s)
		if err != nil {
			return fmt.Errorf("cover: %w", err)
		}
		if seen[n] {
			return fmt.Errorf("cover: %s is given twice", n)
		}
		seen[n] = true
	}
	switch c.Rotate {
	case "", RotateName, RotateVisit:
		if c.Days != 0 {
			return errors.New("cover: days is for rotate days")
		}
	case RotateDays:
		if c.Days < 0 || c.Days > 365 {
			return fmt.Errorf("cover: days: %d is not from 1 to 365", c.Days)
		}
	default:
		return fmt.Errorf("cover: rotate: %q is not %s, %s or %s", c.Rotate, RotateName, RotateDays, RotateVisit)
	}
	return nil
}

// Normalize writes the sites as coverSite does; c is valid.
func (c *Cover) Normalize() {
	if c == nil {
		return
	}
	for i, s := range c.Sites {
		c.Sites[i], _ = coverSite(s)
	}
	if c.Rotate == RotateName {
		c.Rotate = ""
	}
}

func (c Cover) days() int {
	if c.Days > 0 {
		return c.Days
	}
	return coverDays
}

// coverSite checks a site's address and writes it as scheme://host[:port].
func coverSite(s string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%q is not a site's address, https://name", s)
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%q: a site's address alone, with no path, https://name", s)
	}
	host := strings.ToLower(u.Host)
	if p := u.Port(); (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") {
		host = strings.ToLower(u.Hostname())
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	return u.Scheme + "://" + host, nil
}

// cover shows the cover sites, or the server's own page with none.
type cover struct {
	log   *slog.Logger
	now   func() time.Time
	roots *x509.CertPool // the system's if nil; tests give theirs
	// dial is how a site is reached; a plain dialer's if nil.
	dial   func(ctx context.Context, network, addr string) (net.Conn, error)
	client *http.Client
	once   sync.Once

	mu      sync.Mutex
	conf    Cover
	origins map[string]coverOrigin
	state   map[string]coverState
	warned  map[string]time.Time
	pages   coverPages
}

// coverOrigin is where a site leads: its own address after its redirects.
type coverOrigin struct {
	url *url.URL
	at  time.Time
	ok  bool
}

// coverState is how a site last answered.
type coverState struct {
	at     time.Time
	ok     bool
	err    string
	origin string
}

// CoverSite is how one cover site last answered, for the API.
type CoverSite struct {
	Site string `json:"site"`
	// Origin is where it leads, if not to itself.
	Origin string    `json:"origin,omitempty"`
	At     time.Time `json:"at,omitzero"`
	OK     bool      `json:"ok"`
	Error  string    `json:"error,omitempty"`
}

// CoverView is the cover as the API shows it.
type CoverView struct {
	Cover
	State []CoverSite `json:"state"`
}

func newCover(log *slog.Logger, now func() time.Time) *cover {
	return &cover{log: log, now: now, origins: map[string]coverOrigin{}, state: map[string]coverState{}, warned: map[string]time.Time{}}
}

// set takes c into use; the sites are asked at once where they lead, so
// that the first visitor does not wait and the API can say how they
// answer.
func (c *cover) set(conf *Cover) {
	var next Cover
	if conf != nil {
		next = *conf
		next.Sites = slices.Clone(conf.Sites)
		next.Normalize()
	}
	c.mu.Lock()
	same := slices.Equal(c.conf.Sites, next.Sites)
	c.conf = next
	if !same {
		c.pages.clear()
		for site := range c.state {
			if !slices.Contains(next.Sites, site) {
				delete(c.state, site)
				delete(c.origins, site)
			}
		}
	}
	c.mu.Unlock()
	if !same {
		for _, site := range next.Sites {
			go c.origin(context.Background(), site)
		}
	}
}

func (c *cover) config() Cover {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conf
}

// view is the cover and how its sites answered, for the API.
func (c *cover) view() CoverView {
	c.mu.Lock()
	defer c.mu.Unlock()
	v := CoverView{Cover: c.conf, State: []CoverSite{}}
	if v.Rotate == "" && len(v.Sites) > 0 {
		v.Rotate = RotateName
	}
	if v.Rotate == RotateDays && v.Days == 0 {
		v.Days = coverDays
	}
	for _, site := range c.conf.Sites {
		st := c.state[site]
		cs := CoverSite{Site: site, At: st.at, OK: st.ok, Error: st.err}
		if st.origin != "" && st.origin != site {
			cs.Origin = st.origin
		}
		v.State = append(v.State, cs)
	}
	return v
}

// handler serves the cover on a way; secure says the way itself speaks
// TLS, so that the visitor's addresses are https ones.
func (c *cover) handler(secure bool) http.Handler {
	if c == nil {
		return nil // the page
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { c.serve(w, r, secure) })
}

func (c *cover) http() *http.Client {
	c.once.Do(func() {
		dial := c.dial
		if dial == nil {
			d := &net.Dialer{Timeout: 10 * time.Second}
			dial = d.DialContext
		}
		t := &http.Transport{
			Proxy:       nil,
			DialContext: dial,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				raw, err := dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				// A browser's hello: some sites keep out what looks like
				// a program.
				conn, err := carrier.BrowserConn(raw, &utls.Config{ServerName: host, RootCAs: c.roots}, carrier.FingerprintChrome, []string{"http/1.1"})
				if err != nil {
					raw.Close()
					return nil, err
				}
				if err := conn.HandshakeContext(ctx); err != nil {
					raw.Close()
					return nil, err
				}
				return conn, nil
			},
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       90 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
		}
		c.client = &http.Client{
			Transport: t,
			Timeout:   coverTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	})
	return c.client
}

// origin is where site leads: asked once a day, its redirects followed.
func (c *cover) origin(ctx context.Context, site string) *url.URL {
	now := c.now()
	c.mu.Lock()
	o, ok := c.origins[site]
	c.mu.Unlock()
	if ok && (o.ok && now.Sub(o.at) < coverOriginFor || !o.ok && now.Sub(o.at) < coverOriginRetry) {
		return o.url
	}
	given, _ := url.Parse(site)
	o = coverOrigin{url: given, at: now}
	where, err := c.follow(ctx, site)
	if where != nil {
		o.url = where
	}
	o.ok = err == nil
	c.mu.Lock()
	c.origins[site] = o
	c.mu.Unlock()
	c.note(site, o.url, err)
	return o.url
}

// follow asks for a site's first page and follows its redirects, at most
// five, to where it leads.
func (c *cover) follow(ctx context.Context, site string) (*url.URL, error) {
	ctx, cancel := context.WithTimeout(ctx, coverTimeout)
	defer cancel()
	at, _ := url.Parse(site + "/")
	for range 6 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", coverUserAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		resp, err := c.http().Do(req)
		if err != nil {
			return nil, err
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, coverResolveLimit))
		resp.Body.Close()
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			here := &url.URL{Scheme: at.Scheme, Host: at.Host}
			if resp.StatusCode >= 400 {
				// It answers, but not with its page: it may keep out
				// whoever is not a browser, or be down.
				return here, fmt.Errorf("it answers %s", resp.Status)
			}
			return here, nil
		}
		next, err := at.Parse(loc)
		if err != nil || (next.Scheme != "https" && next.Scheme != "http") {
			return &url.URL{Scheme: at.Scheme, Host: at.Host}, nil
		}
		at = next
	}
	return nil, errors.New("it sends elsewhere too many times")
}

// note keeps how a site answered, and says it, once in a while, when it
// does not.
func (c *cover) note(site string, origin *url.URL, err error) {
	now := c.now()
	st := coverState{at: now, ok: err == nil}
	if origin != nil {
		st.origin = origin.Scheme + "://" + origin.Host
	}
	if err != nil {
		st.err = coverError(err)
	}
	c.mu.Lock()
	if !slices.Contains(c.conf.Sites, site) {
		c.mu.Unlock()
		return
	}
	c.state[site] = st
	warn := err != nil && now.Sub(c.warned[site]) >= coverWarnEvery
	if warn {
		c.warned[site] = now
	}
	c.mu.Unlock()
	if warn {
		c.log.Warn("a cover site does not answer", "site", site, "err", err)
	}
}

// coverError says what went wrong in a few words.
func coverError(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// pick is the site shown to r.
func (c *cover) pick(conf Cover, r *http.Request) string {
	n := uint64(len(conf.Sites))
	if n == 1 {
		return conf.Sites[0]
	}
	name := strings.ToLower(hostOnly(r.Host))
	now := c.now().Unix()
	switch conf.Rotate {
	case RotateVisit:
		ip, _, err := net.SplitHostPort(clientAddr(r))
		if err != nil {
			ip = r.RemoteAddr
		}
		return conf.Sites[hash64("visit "+ip+" "+strconv.FormatInt(now/int64(coverVisitFor/time.Second), 10))%n]
	case RotateDays:
		// Each name in its turn through the sites, each period the next;
		// the names do not all change at the same moment.
		period := int64(conf.days()) * 86400
		start := hash64("name " + name)
		turn := uint64((now + int64(hash64("at "+name)%uint64(period))) / period)
		return conf.Sites[(start+turn)%n]
	default:
		return conf.Sites[hash64("name "+name)%n]
	}
}

// answering is site, or, if it did not answer when last asked, the next
// of the sites that did or has not been asked: a visitor sees a site that
// works rather than an error, until the site answers again.
func (c *cover) answering(conf Cover, site string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	i := slices.Index(conf.Sites, site)
	if i < 0 {
		return site
	}
	for k := range conf.Sites {
		s := conf.Sites[(i+k)%len(conf.Sites)]
		if st, asked := c.state[s]; !asked || st.ok {
			return s
		}
	}
	return site
}

func hash64(s string) uint64 {
	h := fnv.New64a()
	io.WriteString(h, s)
	return h.Sum64()
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// ours is the visitor's address of the server: the scheme and the name
// they reached it by.
func ours(r *http.Request, secure bool) string {
	scheme := "http"
	if secure || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (c *cover) serve(w http.ResponseWriter, r *http.Request, secure bool) {
	conf := c.config()
	if len(conf.Sites) == 0 {
		servePageHTTP(w, r)
		return
	}
	site := c.answering(conf, c.pick(conf, r))
	origin := c.origin(r.Context(), site)
	given, _ := url.Parse(site)
	if r.Host == "" || strings.EqualFold(r.Host, origin.Host) || strings.EqualFold(r.Host, given.Host) {
		// A site that is this server itself would ask itself for ever.
		servePageHTTP(w, r)
		return
	}
	us := ours(r, secure)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		p, err := c.fetch(r.Context(), site, origin, r, r.Method, http.MaxBytesReader(w, r.Body, coverAskMax), us)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}
		p.write(w, r)
		return
	}
	key := origin.String() + " " + r.URL.RequestURI() + " " + us
	now := c.now()
	c.mu.Lock()
	kept := c.pages.get(key)
	c.mu.Unlock()
	if kept != nil && now.Sub(kept.at) < coverFresh {
		kept.write(w, r)
		return
	}
	p, err := c.fetch(r.Context(), site, origin, r, http.MethodGet, nil, us)
	if err != nil {
		if kept != nil && now.Sub(kept.at) < coverStale {
			kept.write(w, r)
			return
		}
		// Another site that answers, rather than an error.
		next := c.answering(conf, site)
		if next == site {
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}
		site, origin = next, c.origin(r.Context(), next)
		key = origin.String() + " " + r.URL.RequestURI() + " " + us
		if p, err = c.fetch(r.Context(), site, origin, r, http.MethodGet, nil, us); err != nil {
			http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
			return
		}
	}
	if p.rest == nil && p.keepable() {
		c.mu.Lock()
		c.pages.put(key, p)
		c.mu.Unlock()
	}
	p.write(w, r)
}

// coverPage is a site's answer, as the visitor gets it.
type coverPage struct {
	status int
	header http.Header
	body   []byte
	// rest is what follows body of an answer too long to keep or change;
	// nil if body is all of it.
	rest io.ReadCloser
	at   time.Time
}

func (p *coverPage) keepable() bool {
	switch p.status {
	case 200, 203, 204, 301, 308, 404, 410:
		return len(p.body) <= coverEntryMax
	}
	return false
}

func (p *coverPage) size() int { return len(p.body) + 512 }

func (p *coverPage) write(w http.ResponseWriter, r *http.Request) {
	for k, v := range p.header {
		w.Header()[k] = v
	}
	if r.Method == http.MethodHead {
		if p.rest == nil {
			w.Header().Set("Content-Length", strconv.Itoa(len(p.body)))
		} else {
			p.rest.Close()
		}
		w.WriteHeader(p.status)
		return
	}
	send := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(p.status)
		w.Write(p.body)
		if p.rest != nil {
			io.Copy(w, p.rest)
			p.rest.Close()
		}
	}
	if p.rest == nil && compressible(p.header.Get("Content-Type")) && p.header.Get("Content-Encoding") == "" {
		serveCompressed(w, r, http.HandlerFunc(send))
		return
	}
	if p.rest == nil {
		w.Header().Set("Content-Length", strconv.Itoa(len(p.body)))
	}
	send(w, r)
}

// fetch asks site, which leads to origin, for what r asks, and makes its
// answer the visitor's: the site's addresses made ours (us), and what
// would tie the server's name to the site, or keep the visitor to it,
// left out.
func (c *cover) fetch(ctx context.Context, site string, origin *url.URL, r *http.Request, method string, body io.Reader, us string) (*coverPage, error) {
	u := *origin
	u.Path, u.RawPath, u.RawQuery = r.URL.Path, r.URL.RawPath, r.URL.RawQuery
	ctx, cancel := context.WithTimeout(ctx, coverTimeout)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		cancel()
		return nil, err
	}
	// What the visitor asks for, as they ask it; not who they are, nor
	// their cookies.
	for _, h := range []string{"User-Agent", "Accept", "Accept-Language", "Content-Type"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", coverUserAgent)
	}
	resp, err := c.http().Do(req)
	if err != nil {
		cancel()
		c.note(site, origin, err)
		return nil, err
	}
	if resp.StatusCode >= 500 || resp.StatusCode >= 400 && r.URL.Path == "/" {
		c.note(site, origin, fmt.Errorf("it answers %s", resp.Status))
	} else {
		c.note(site, origin, nil)
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, coverRewriteMax+1))
	if err != nil {
		resp.Body.Close()
		cancel()
		return nil, err
	}
	p := &coverPage{status: resp.StatusCode, header: coverHeader(resp.Header), body: head, at: c.now()}
	sw := c.swapper(site, origin, us)
	if loc := p.header.Get("Location"); loc != "" {
		p.header.Set("Location", sw.location(&u, loc))
	}
	if len(head) > coverRewriteMax {
		p.rest = &cancelOnClose{ReadCloser: resp.Body, cancel: cancel}
		return p, nil
	}
	resp.Body.Close()
	cancel()
	if rewritable(p.header.Get("Content-Type")) && p.header.Get("Content-Encoding") == "" {
		p.body = sw.text(p.body)
	}
	return p, nil
}

type cancelOnClose struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c *cancelOnClose) Close() error {
	err := c.ReadCloser.Close()
	c.cancel()
	return err
}

// coverDropped are a site's headers that the visitor does not get: those
// that would tie the server's name to the site's rules (HSTS, its other
// ports and HTTP/3, its policies and where reports of them go), cookies,
// those of the site's own CDN, and those the server writes itself.
var coverDropped = []string{
	"Strict-Transport-Security", "Alt-Svc", "Content-Security-Policy", "Content-Security-Policy-Report-Only",
	"Report-To", "Reporting-Endpoints", "Nel", "Expect-Ct", "Public-Key-Pins", "Public-Key-Pins-Report-Only",
	"Set-Cookie", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "Date", "Age", "Via",
	"Proxy-Connection", "Upgrade", "Trailer", "Server-Timing", "Origin-Agent-Cluster",
}

func coverHeader(in http.Header) http.Header {
	out := in.Clone()
	for _, h := range coverDropped {
		out.Del(h)
	}
	for k := range out {
		if strings.HasPrefix(k, "Cf-") || strings.HasPrefix(k, "X-Amz-Cf-") {
			delete(out, k)
		}
	}
	if strings.Contains(strings.ToLower(out.Get("Server")), "cloudflare") {
		out.Del("Server")
	}
	return out
}

func rewritable(contentType string) bool {
	t, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	if strings.HasPrefix(t, "text/") {
		return true
	}
	switch t {
	case "application/javascript", "application/x-javascript", "application/json", "application/ld+json",
		"application/manifest+json", "application/xml", "application/xhtml+xml", "application/rss+xml",
		"application/atom+xml", "image/svg+xml":
		return true
	}
	return false
}

func compressible(contentType string) bool { return rewritable(contentType) }

// coverSwapper makes a site's addresses ours.
type coverSwapper struct {
	hosts  map[string]bool
	scheme string
	host   string
	re     *regexp.Regexp
}

// swapper is for one site, as it leads to origin, shown at us.
func (c *cover) swapper(site string, origin *url.URL, us string) *coverSwapper {
	given, _ := url.Parse(site)
	o, _ := url.Parse(us)
	sw := &coverSwapper{hosts: map[string]bool{}, scheme: o.Scheme, host: o.Host}
	for _, h := range []string{strings.ToLower(given.Host), strings.ToLower(origin.Host)} {
		sw.hosts[h] = true
		if bare, ok := strings.CutPrefix(h, "www."); ok {
			sw.hosts[bare] = true
		} else if net.ParseIP(hostOnly(h)) == nil {
			sw.hosts["www."+h] = true
		}
	}
	var alts []string
	for h := range sw.hosts {
		alts = append(alts, regexp.QuoteMeta(h))
	}
	// Longer first, so that www.name is not taken for name.
	slices.SortFunc(alts, func(a, b string) int { return len(b) - len(a) })
	// An address, with its scheme or without, its slashes as they are or
	// escaped as in JSON, and what follows it not part of a longer name.
	sw.re = regexp.MustCompile(`(?i)(https?:)?(//|\\/\\/)(` + strings.Join(alts, "|") + `)(:443|:80)?([^A-Za-z0-9.\-]|$)`)
	return sw
}

func (sw *coverSwapper) text(b []byte) []byte {
	if !bytes.Contains(b, []byte("//")) {
		return b
	}
	return sw.re.ReplaceAllFunc(b, func(m []byte) []byte {
		g := sw.re.FindSubmatch(m)
		var out []byte
		if len(g[1]) > 0 {
			out = append(out, sw.scheme+":"...)
		}
		out = append(out, g[2]...)
		out = append(out, sw.host...)
		return append(out, g[5]...)
	})
}

// location makes a redirect to the site's own name one to ours; at is
// what was asked, for a relative one.
func (sw *coverSwapper) location(at *url.URL, loc string) string {
	u, err := at.Parse(loc)
	if err != nil || !sw.hosts[strings.ToLower(u.Host)] {
		return loc
	}
	if !strings.Contains(loc, "//") {
		return loc // relative: it stays with us as it is
	}
	u.Scheme, u.Host = sw.scheme, sw.host
	return u.String()
}

// coverPages are the pages kept, the least lately shown let go first.
type coverPages struct {
	byKey map[string]*list.Element
	order list.List
	size  int
}

type coverKept struct {
	key  string
	page *coverPage
}

func (c *coverPages) get(key string) *coverPage {
	e, ok := c.byKey[key]
	if !ok {
		return nil
	}
	c.order.MoveToFront(e)
	return e.Value.(*coverKept).page
}

func (c *coverPages) put(key string, p *coverPage) {
	if c.byKey == nil {
		c.byKey = map[string]*list.Element{}
	}
	if e, ok := c.byKey[key]; ok {
		c.size -= e.Value.(*coverKept).page.size()
		c.order.Remove(e)
	}
	c.byKey[key] = c.order.PushFront(&coverKept{key, p})
	c.size += p.size()
	for c.size > coverCacheMax && c.order.Len() > 1 {
		e := c.order.Back()
		k := e.Value.(*coverKept)
		c.order.Remove(e)
		delete(c.byKey, k.key)
		c.size -= k.page.size()
	}
}

func (c *coverPages) clear() {
	c.byKey = nil
	c.order.Init()
	c.size = 0
}

// Cover is the cover sites, how one is chosen, and how each last
// answered.
func (s *Server) Cover() CoverView {
	if s.cover == nil {
		return CoverView{State: []CoverSite{}}
	}
	return s.cover.view()
}

// SetCover sets the cover sites and how one is chosen; with no sites, the
// server's own page is shown again.
func (s *Server) SetCover(c Cover) error {
	if err := c.Validate(); err != nil {
		return badRequest("%v", err)
	}
	c.Normalize()
	var next *Cover
	if len(c.Sites) > 0 || c.Rotate != "" {
		next = &c
	}
	_, err := s.change(func(f *File) error {
		f.Cover = next
		return nil
	})
	return err
}
