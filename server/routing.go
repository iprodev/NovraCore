// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// Routing says where the server reaches its clients' destinations from,
// as Xray's routing does: each rule sends what it fits to an outbound —
// "direct" (the server's own network), "block", or one of Outbounds, a
// proxy — or to one of Balancers, which chooses an outbound; and what no
// rule fits goes to Default. It is read as Xray writes it too (UnmarshalJSON).
type Routing struct {
	// Rules are looked at in order; the first that fits decides. They
	// are written as the client's are (domain, domain_suffix, ip, list,
	// port, network, protocol), and may ask who wants the destination
	// (user, source_ip, inbound_tag) and what an HTTP request says (attrs),
	// with "outbound" naming where to; their "action" is not used.
	Rules []RoutingRule `json:"rules,omitempty"`
	// Default is where a destination no rule fits goes: "direct" if not
	// given, "block", or the tag of an outbound or a balancer.
	Default string `json:"default,omitempty"`
	// DomainStrategy is "as_is" (the default), "ip_if_non_match" or
	// "ip_on_demand": whether a name is looked up for rules by address.
	DomainStrategy string `json:"domain_strategy,omitempty"`
	// Lists are lists of the operator's own: a name, and the file.
	Lists map[string]string `json:"lists,omitempty"`
	// Outbounds are the proxies rules may send destinations to.
	Outbounds []Outbound `json:"outbounds,omitempty"`
	// Balancers choose among outbounds for each connection.
	Balancers []Balancer `json:"balancers,omitempty"`
	// Observatory or BurstObservatory, one of the two, tries outbounds all the
	// time, for balancers to choose by how they do.
	Observatory      *Observatory      `json:"observatory,omitempty"`
	BurstObservatory *BurstObservatory `json:"burst_observatory,omitempty"`

	// torrentsAllowed says that it was read with "torrents": "allow".
	torrentsAllowed bool
}

// Plain reports whether r has nothing that says where a destination goes: all
// are reached directly.
func (r *Routing) Plain() bool {
	return r == nil || len(r.Rules) == 0 && len(r.Outbounds) == 0 && len(r.Lists) == 0 && len(r.Balancers) == 0 &&
		r.Observatory == nil && r.BurstObservatory == nil &&
		(r.Default == "" || r.Default == OutboundDirect) && r.DomainStrategy == ""
}

// RoutingRule is a rule of a routing: what it fits (domain, domain_suffix,
// ip, list, port, network, protocol, attrs, user, source_ip, inbound_tag),
// its outbound or balancer, its name (rule_tag), and who is told (webhook).
type RoutingRule = router.Rule

// Webhook is who is told of the connections a rule fits.
type Webhook = router.Webhook

// The outbounds every routing has.
const (
	OutboundDirect = "direct"
	OutboundBlock  = "block"
)

// Kinds of outbound.
const (
	OutboundSOCKS5 = "socks5"
	OutboundHTTP   = "http"
)

// Outbound is a proxy destinations can be sent through. With several
// servers, connections are spread over them in turn, and a server that
// does not answer is left alone for a while.
type Outbound struct {
	Tag string `json:"tag"`
	// Type is "socks5" or "http" (HTTP CONNECT, which carries no UDP).
	Type string `json:"type"`
	// Servers are the proxy's addresses, host:port.
	Servers  []string `json:"servers"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
}

// maxOutbounds and maxOutboundServers keep a file from being a way to make
// the server slow.
const (
	maxOutbounds       = 64
	maxOutboundServers = 256
	// restAfterFailure is how long a proxy's server that did not answer
	// is left alone.
	restAfterFailure = 30 * time.Second
	// connectTime is how long a proxy's server may take to take a connection and let
	// the server in, and connectTimeOfMany that where a balancer has another proxy to go
	// on to: a relay gives up after 15 seconds in all.
	connectTime       = 15 * time.Second
	connectTimeOfMany = 4 * time.Second
	// udpRefused is how long a proxy that refused to carry UDP is not chosen for it.
	udpRefused = 10 * time.Minute
)

// Validate checks the routing without reading the files it names.
func (r *Routing) Validate() error {
	if r == nil {
		return nil
	}
	_, err := r.config()
	if err != nil {
		return err
	}
	return r.check()
}

func (r *Routing) check() error {
	if len(r.Outbounds) > maxOutbounds {
		return fmt.Errorf("routing: outbounds: at most %d", maxOutbounds)
	}
	tags := map[string]bool{OutboundDirect: true, OutboundBlock: true}
	for i, o := range r.Outbounds {
		bad := func(format string, a ...any) error {
			return fmt.Errorf("routing: outbounds[%d]: %s", i, fmt.Sprintf(format, a...))
		}
		if !goodTag(o.Tag) {
			return bad("tag: 1 to 64 of a-z, 0-9, - and _")
		}
		if tags[o.Tag] {
			return bad("tag %q is taken", o.Tag)
		}
		tags[o.Tag] = true
		if o.Type != OutboundSOCKS5 && o.Type != OutboundHTTP {
			return bad("type: want %s or %s", OutboundSOCKS5, OutboundHTTP)
		}
		if len(o.Servers) == 0 || len(o.Servers) > maxOutboundServers {
			return bad("servers: from 1 to %d, as host:port", maxOutboundServers)
		}
		for _, srv := range o.Servers {
			host, port, err := net.SplitHostPort(srv)
			if err != nil || host == "" || port == "" {
				return bad("servers: %q is not host:port", srv)
			}
		}
		if len(o.Username) > 255 || len(o.Password) > 255 {
			return bad("the name and password are 255 bytes at most")
		}
	}
	if _, err := planOf(r); err != nil {
		return fmt.Errorf("routing: %w", err)
	}
	if len(r.Balancers) > maxBalancers {
		return fmt.Errorf("routing: balancers: at most %d", maxBalancers)
	}
	for i, b := range r.Balancers {
		if _, err := newBalancer(b, r); err != nil {
			return fmt.Errorf("routing: balancers[%d]: %w", i, err)
		}
		if tags[b.Tag] {
			return fmt.Errorf("routing: balancers[%d]: tag %q is taken", i, b.Tag)
		}
		tags[b.Tag] = true
	}
	known := func(tag string) bool { return tag == "" || tags[tag] }
	for i, rule := range r.Rules {
		if rule.Outbound == "" {
			return fmt.Errorf("routing: rules[%d]: outbound: where what it fits goes (direct, block, or the tag of an outbound or a balancer)", i)
		}
		if !known(rule.Outbound) {
			return fmt.Errorf("routing: rules[%d]: there is no outbound %q", i, rule.Outbound)
		}
		if err := checkWebhook(rule.Webhook); err != nil {
			return fmt.Errorf("routing: rules[%d]: webhook: %w", i, err)
		}
	}
	if !known(r.Default) {
		return fmt.Errorf("routing: default: there is no outbound %q", r.Default)
	}
	return nil
}

// goodTag reports whether tag can name an outbound.
func goodTag(tag string) bool {
	if tag == "" || len(tag) > 64 {
		return false
	}
	return strings.Trim(tag, "abcdefghijklmnopqrstuvwxyz0123456789-_") == ""
}

// config is the routing as the router takes it: outbounds become actions,
// a proxy the action tunnel.
func (r *Routing) config() (router.Config, error) {
	c := router.Config{DomainStrategy: r.DomainStrategy, Lists: r.Lists, Default: router.Direct, Server: true}
	action := func(tag string) (router.Action, string) {
		switch tag {
		case "", OutboundDirect:
			return router.Direct, ""
		case OutboundBlock:
			return router.Block, ""
		}
		return router.Tunnel, tag
	}
	for _, rule := range r.Rules {
		rule.Action, rule.Outbound = action(rule.Outbound)
		c.Rules = append(c.Rules, rule)
	}
	// A proxy by default is the router's tunnel, with no profile named.
	c.Default, _ = action(r.Default)
	if err := c.Validate(); err != nil {
		return router.Config{}, fmt.Errorf("routing: %w", err)
	}
	return c, nil
}

// routes is a routing ready for the relay.
type routes struct {
	router    *router.Router
	rules     []RoutingRule
	outbounds map[string]*pool
	balancers map[string]*balancer
	// protocols says that what an application speaks has to be known before its
	// destination is reached (waitsFor).
	protocols bool
	// byDefault is where what no rule fits goes.
	byDefault string
	// ways are the outbounds the QUIC connections of each device go to, by their
	// tags; who says whom a stream is of.
	ways *router.Ways[string]
	who  func(ctx context.Context) asker
	// seen is what is known of an outbound that is tried (observatory), nil for one
	// that is not.
	seen func(tag string) *sight
	// told is told of each connection a rule with a name or a webhook decides, nil
	// where nobody is.
	told func(ctx context.Context, rule *RoutingRule, q router.Query, outbound string)
}

// asker is whom a stream is of.
type asker struct {
	user, device string
	// from is where the device comes from now, as far as that is known, and inbounds
	// the ways it comes by: each as its type, and with its port.
	from     []netip.AddrPort
	inbounds []string
}

// newRoutes makes the relay's router of r, reading the lists it names
// from beside the file (dir). keep, if not nil, is told of each UDP socket opened
// towards a proxy (udpfrag.Sockets).
func newRoutes(r *Routing, dir string, keep func(*net.UDPConn) error) (*routes, error) {
	c, err := r.config()
	if err != nil {
		return nil, err
	}
	rt, err := router.NewWith(c, router.Options{Geo: geo.Files{Dir: dir}})
	if err != nil {
		return nil, fmt.Errorf("routing: %w", err)
	}
	rt = rt.WithResolver(func(ctx context.Context, name string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	})
	out := &routes{
		router: rt, rules: r.Rules, outbounds: map[string]*pool{}, balancers: map[string]*balancer{}, ways: &router.Ways[string]{},
		who: func(context.Context) asker { return asker{} }, seen: func(string) *sight { return nil },
		byDefault: cmp.Or(r.Default, OutboundDirect),
	}
	for _, o := range r.Outbounds {
		out.outbounds[o.Tag] = newPool(o, keep)
	}
	for _, b := range r.Balancers {
		if out.balancers[b.Tag], err = newBalancer(b, r); err != nil {
			return nil, fmt.Errorf("routing: balancer %q: %w", b.Tag, err)
		}
	}
	out.protocols = slices.ContainsFunc(r.Rules, waitsFor)
	return out, nil
}

// waitsFor reports whether a destination is reached only once it is known whether its
// application speaks what rule is for. BitTorrent that goes nowhere is broken off as it
// is recognized, before any of it was sent on (torrents.Guard): nothing waits for that.
func waitsFor(rule RoutingRule) bool {
	return slices.ContainsFunc(rule.Protocol, func(p string) bool {
		return p != torrentsProtocol || rule.Outbound != OutboundBlock
	})
}

func (r *routes) Names() bool            { return r.router.Names() }
func (r *routes) Protocols() bool        { return r.protocols }
func (r *routes) Attrs(port uint16) bool { return r.router.Attrs(port) }

var (
	// errBlocked is a destination the routing refuses.
	errBlocked = errors.New("blocked by the routing")
	// errWhichWay is a QUIC connection that goes on in another flow, to where some
	// go one way and some another: it stays on the port it had.
	errWhichWay = errors.New("a QUIC connection goes on, and which way it went is not known")
)

func (r *routes) Decide(ctx context.Context, network string, dst transport.Address, seen relay.Seen) (relay.Outbound, error) {
	to, err := r.where(ctx, router.Query{Network: network, Dst: dst, Name: seen.Name, Protocol: seen.Protocol, Attrs: seen.Attrs})
	if err != nil {
		return nil, err
	}
	return to.outbound()
}

func (r *routes) DecideQUIC(ctx context.Context, dst transport.Address, name string) (relay.Outbound, func() func(), error) {
	to, err := r.where(ctx, router.Query{Network: "udp", Dst: dst, Name: name, Protocol: "quic"})
	if err != nil {
		return nil, nil, err
	}
	return r.outboundQUIC(ctx, dst, to)
}

func (r *routes) ContinueQUIC(ctx context.Context, dst transport.Address) (out relay.Outbound, opened func() func(), known bool, err error) {
	switch tag, different := r.ways.Of(r.deviceTo(ctx, dst)); different {
	case 0:
		return nil, nil, false, nil
	case 1:
		out, opened, err = r.outboundQUIC(ctx, dst, &destined{r: r, network: "udp", tag: tag})
		return out, opened, true, err
	}
	return nil, nil, true, errWhichWay
}

// outboundQUIC returns the outbound of a flow of QUIC to dst, and what has it remembered
// while that is open.
func (r *routes) outboundQUIC(ctx context.Context, dst transport.Address, to *destined) (relay.Outbound, func() func(), error) {
	out, err := to.outbound()
	if err != nil {
		return nil, nil, err
	}
	device, at := r.deviceTo(ctx, dst)
	return out, func() func() { return r.ways.Took(device, at, to.tag) }, nil
}

// deviceTo returns what the ways of the device a stream is of are kept under, and dst, an
// address, as they have it.
func (r *routes) deviceTo(ctx context.Context, dst transport.Address) (device string, at netip.AddrPort) {
	who := r.who(ctx)
	ip, _ := dst.IP()
	return who.user + "\x00" + who.device, netip.AddrPortFrom(ip.Unmap(), dst.Port())
}

// decide asks the rules about q, and says who asks where they want to know.
func (r *routes) decide(ctx context.Context, q router.Query) (router.Decision, router.Query) {
	if r.router.AsksWho() {
		who := r.who(ctx)
		q.User, q.Inbounds, q.Sources = who.user, who.inbounds, nil
		for _, at := range who.from {
			q.Sources = append(q.Sources, at.Addr())
		}
	}
	return r.router.Decide(ctx, q), q
}

// where returns where the rules send q, or an error where they refuse it.
func (r *routes) where(ctx context.Context, q router.Query) (*destined, error) {
	d, q := r.decide(ctx, q)
	tag := OutboundDirect
	switch d.Action {
	case router.Block:
		tag = OutboundBlock
	case router.Tunnel:
		tag = cmp.Or(d.Outbound, r.byDefault)
	}
	to := r.to(tag, q.Network)
	r.tell(ctx, d, q, to.tag)
	if to.tag == OutboundBlock {
		return nil, errBlocked
	}
	return to, nil
}

// tell has whoever is told of what a rule decides told of it (told).
func (r *routes) tell(ctx context.Context, d router.Decision, q router.Query, outbound string) {
	if r.told == nil || d.Rule < 1 || d.Rule > len(r.rules) {
		return
	}
	if rule := &r.rules[d.Rule-1]; rule.RuleTag != "" || rule.Webhook != nil {
		r.told(ctx, rule, q, outbound)
	}
}

// to returns where a connection goes that the rules send to a tag, an outbound's or a
// balancer's.
func (r *routes) to(tag, network string) *destined {
	b := r.balancers[tag]
	if b == nil {
		return &destined{r: r, network: network, tag: tag}
	}
	of := r.known()
	if network == "udp" && len(b.among(network, of)) == 0 && len(b.among("tcp", of)) > 0 {
		// None of those that will do carries UDP: it is refused, and the application goes
		// on over TCP, which one of them takes. Were it sent elsewhere, a site would see
		// the one address over HTTP/3 and the other without.
		return &destined{r: r, network: network, tag: OutboundBlock}
	}
	if picked := b.pick(network, of); picked != "" {
		return &destined{r: r, network: network, tag: picked, by: b}
	}
	// None of its outbounds will do. As in Xray, its fallback takes the connection, or
	// where there is none what takes all that no rule fits.
	next := cmp.Or(b.FallbackTag, r.byDefault)
	other := r.balancers[next]
	if other != nil && other != b {
		if picked := other.pick(network, of); picked != "" {
			return &destined{r: r, network: network, tag: picked, by: other}
		}
		next = other.FallbackTag
	}
	if next == "" || r.balancers[next] != nil {
		next = b.any() // there is nothing better than to try
	}
	return &destined{r: r, network: network, tag: next}
}

// known returns what is known of the outbounds, for a balancer.
func (r *routes) known() known {
	return known{
		seen:  r.seen,
		rests: func(tag string) bool { p := r.outbounds[tag]; return p != nil && p.rests() },
		noUDP: func(tag string) bool { p := r.outbounds[tag]; return p != nil && p.refusesUDP() },
	}
}

// destined is where one connection goes: an outbound, by its tag, and the balancer that
// chose it, if one did. It is the relay's outbound where that is a proxy.
type destined struct {
	r       *routes
	network string
	tag     string
	by      *balancer
}

// outbound returns the relay's outbound, nil for the server's own network.
func (d *destined) outbound() (relay.Outbound, error) {
	if d.tag == OutboundDirect {
		return nil, nil
	}
	if d.r.outbounds[d.tag] == nil {
		return nil, fmt.Errorf("no outbound %q", d.tag)
	}
	return d, nil
}

func (d *destined) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return d.dial(ctx, func(p *pool, within time.Duration) (net.Conn, error) { return p.dialStream(ctx, dst, within) })
}

func (d *destined) DialPacket(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return d.dial(ctx, func(p *pool, within time.Duration) (net.Conn, error) { return p.dialPacket(ctx, dst, within) })
}

// dial dials through the outbound. Where that does not answer and a balancer chose it, the
// balancer chooses another proxy, twice at most: it leaves alone those that did not answer.
func (d *destined) dial(ctx context.Context, through func(p *pool, within time.Duration) (net.Conn, error)) (net.Conn, error) {
	others := d.r.known()
	others.rests = func(tag string) bool { return d.r.outbounds[tag] == nil || d.r.outbounds[tag].rests() }
	for tries := 0; ; tries++ {
		p, within := d.r.outbounds[d.tag], connectTime
		if d.by != nil && len(d.by.tags) > 1 && tries < 2 {
			within = connectTimeOfMany
		}
		conn, err := through(p, within)
		if err == nil || d.by == nil || tries == 2 || ctx.Err() != nil || !p.rests() && !(d.network == "udp" && p.refusesUDP()) {
			return conn, err
		}
		next := d.by.pick(d.network, others)
		if next == d.tag || d.r.outbounds[next] == nil {
			return nil, err
		}
		d.tag = next
	}
}

// pool is an outbound: its servers, taken in turn.
type pool struct {
	o    Outbound
	keep func(*net.UDPConn) error
	// dial connects to one of the servers, which has within to take the connection.
	dial   func(ctx context.Context, server string, within time.Duration) (net.Conn, error)
	next   atomic.Uint64
	mu     sync.Mutex
	failed map[string]time.Time // servers that did not answer, and when
	// unreached are those of them that were not reached, or let nobody in: the others may
	// have waited for a destination that does not answer itself.
	unreached map[string]time.Time
	noUDP     time.Time // when it refused to carry UDP
}

func newPool(o Outbound, keep func(*net.UDPConn) error) *pool {
	return &pool{o: o, keep: keep, failed: map[string]time.Time{}, unreached: map[string]time.Time{}, dial: func(ctx context.Context, server string, within time.Duration) (net.Conn, error) {
		return (&net.Dialer{Timeout: within}).DialContext(ctx, "tcp", server)
	}}
}

// socks returns the client of one of the servers.
func (p *pool) socks(server string, within time.Duration) *socks5.Client {
	return &socks5.Client{Server: server, Username: p.o.Username, Password: p.o.Password, Within: within, Keep: p.keep, Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
		return p.dial(ctx, addr, within)
	}}
}

// order is the pool's servers to try: in turn, those that failed lately
// last.
func (p *pool) order() []string {
	n := len(p.o.Servers)
	start := int(p.next.Add(1) % uint64(n))
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	var good, resting []string
	for i := range n {
		s := p.o.Servers[(start+i)%n]
		if t, ok := p.failed[s]; ok && now.Sub(t) < restAfterFailure {
			resting = append(resting, s)
		} else {
			good = append(good, s)
		}
	}
	return append(good, resting...)
}

// refusesUDP reports whether it refused to carry UDP lately.
func (p *pool) refusesUDP() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.noUDP.IsZero() && time.Since(p.noUDP) < udpRefused
}

// rests reports whether none of its servers was reached when it was tried last, a short
// while ago.
func (p *pool) rests() bool {
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.o.Servers {
		if t, ok := p.unreached[s]; !ok || now.Sub(t) >= restAfterFailure {
			return false
		}
	}
	return true
}

// result notes how one of the servers did.
func (p *pool) result(ctx context.Context, server string, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		return // whoever wanted it is gone
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	var de *transport.DialError
	var ue *socks5.UnreachedError
	switch refused := errors.As(err, &de); {
	case errors.As(err, &ue):
		p.unreached[server] = time.Now()
		if !refused {
			p.failed[server] = time.Now()
		}
	case err == nil:
		delete(p.failed, server)
		delete(p.unreached, server)
	default:
		delete(p.unreached, server)
		if !refused { // the proxy's own refusal is no failure of it
			p.failed[server] = time.Now()
		}
	}
}

func (p *pool) dialStream(ctx context.Context, dst transport.Address, within time.Duration) (net.Conn, error) {
	var last error
	for _, server := range p.order() {
		var conn net.Conn
		var err error
		if p.o.Type == OutboundHTTP {
			if conn, err = p.dial(ctx, server, within); err != nil {
				err = &socks5.UnreachedError{Err: err}
			} else {
				conn, err = httpConnect(ctx, conn, p.o.Username, p.o.Password, dst)
			}
		} else {
			conn, err = p.socks(server, within).DialStream(ctx, dst)
		}
		p.result(ctx, server, err)
		if err == nil {
			return conn, nil
		}
		last = err
		var de *transport.DialError
		if errors.As(err, &de) || ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("outbound %s: %w", p.o.Tag, last)
}

func (p *pool) dialPacket(ctx context.Context, dst transport.Address, within time.Duration) (net.Conn, error) {
	if p.o.Type == OutboundHTTP {
		return nil, fmt.Errorf("outbound %s: an HTTP proxy carries no UDP", p.o.Tag)
	}
	var last error
	for _, server := range p.order() {
		conn, err := p.socks(server, within).DialPacket(ctx, dst)
		p.result(ctx, server, err)
		if err == nil {
			return conn, nil
		}
		last = err
		var de *transport.DialError
		if errors.As(err, &de) { // of UDP as a whole: it was not told where to yet
			p.mu.Lock()
			p.noUDP = time.Now()
			p.mu.Unlock()
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("outbound %s: %w", p.o.Tag, last)
}

// httpConnect reaches dst through an HTTP proxy, which conn is to, with CONNECT.
func httpConnect(ctx context.Context, conn net.Conn, user, password string, dst transport.Address) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	target := dst.String()
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if user != "" {
		req += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password)) + "\r\n"
	}
	if _, err := conn.Write([]byte(req + "\r\n")); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		code := transport.DialConnectionRefused
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusProxyAuthRequired {
			code = transport.DialNotAllowed
		}
		err := &transport.DialError{Code: code, Err: fmt.Errorf("the proxy answered %s", resp.Status)}
		if resp.StatusCode == http.StatusProxyAuthRequired {
			return nil, &socks5.UnreachedError{Err: err}
		}
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &buffered{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// buffered is a connection some of whose bytes were already read into r.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

// RouteTest asks where the routing sends a destination.
type RouteTest struct {
	// Destination is a name or an address, with a port or not (443).
	Destination string `json:"destination"`
	// Network is "tcp" (if empty) or "udp".
	Network string `json:"network,omitempty"`
	// Protocol and Attrs are what the application speaks, and what its HTTP
	// request says; User, SourceIP and InboundTag, who asks: a user, the address
	// their device comes from, and the way in ("ssh:22").
	Protocol   string            `json:"protocol,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
	User       string            `json:"user,omitempty"`
	SourceIP   string            `json:"source_ip,omitempty"`
	InboundTag string            `json:"inbound_tag,omitempty"`
	// Routing, if given, is asked instead of the server's own: a routing
	// not saved yet.
	Routing *Routing `json:"routing,omitempty"`
}

// RouteResult is where a destination goes.
type RouteResult struct {
	// Outbound is "direct", "block", or the tag of a proxy.
	Outbound string `json:"outbound"`
	// Balancer is the balancer the rule names, which chose the outbound: the next
	// connection may go to another.
	Balancer string `json:"balancer,omitempty"`
	// Why names what decided: "rule 2", "default".
	Why string `json:"why"`
	// Rule is the number of the rule that decided, from 1; 0 for none. RuleTag is
	// its name.
	Rule    int    `json:"rule,omitempty"`
	RuleTag string `json:"rule_tag,omitempty"`
	// Addresses are those the name was looked up as, where a rule asked
	// for addresses.
	Addresses []string `json:"addresses,omitempty"`
}

// TestRoute says where the routing sends a destination, by the same rules
// the relay goes by (a name is matched as a name, as the client sent it).
func (s *Server) TestRoute(ctx context.Context, req RouteTest) (RouteResult, error) {
	dest := strings.TrimSpace(req.Destination)
	dest = strings.TrimPrefix(strings.TrimPrefix(dest, "https://"), "http://")
	if i := strings.IndexAny(dest, "/?#"); i >= 0 {
		dest = dest[:i]
	}
	if dest == "" {
		return RouteResult{}, badRequest("destination: a name or an address")
	}
	if _, _, err := net.SplitHostPort(dest); err != nil {
		dest = net.JoinHostPort(strings.Trim(dest, "[]"), "443")
	}
	dst, err := transport.ParseAddress(dest)
	if err != nil {
		return RouteResult{}, badRequest("destination: %v", err)
	}
	network := req.Network
	if network == "" {
		network = "tcp"
	}
	if network != "tcp" && network != "udp" {
		return RouteResult{}, badRequest("network: tcp or udp")
	}
	who := asker{user: req.User}
	if req.SourceIP != "" {
		from, err := netip.ParseAddr(strings.TrimSpace(req.SourceIP))
		if err != nil {
			return RouteResult{}, badRequest("source_ip: %q is not an address", req.SourceIP)
		}
		who.from = []netip.AddrPort{netip.AddrPortFrom(from.Unmap(), 0)}
	}
	if kind, _, one := strings.Cut(req.InboundTag, ":"); one {
		who.inbounds = []string{kind, req.InboundTag}
	} else if kind != "" {
		who.inbounds = []string{kind}
	}
	routing := req.Routing
	if routing == nil {
		own := s.Routing()
		routing = &own
	}
	if err := routing.Validate(); err != nil {
		return RouteResult{}, badRequest("%v", err)
	}
	if len(routing.Rules) == 0 && routing.Default == "" {
		return RouteResult{Outbound: OutboundDirect, Why: "no routing"}, nil
	}
	rt, err := newRoutes(routing, s.dir, nil)
	if err != nil {
		return RouteResult{}, badRequest("%v", err)
	}
	rt.who = func(context.Context) asker { return who }
	rt.seen = s.observatory.sight
	var looked []netip.Addr
	rt.router = rt.router.WithResolver(func(ctx context.Context, name string) ([]netip.Addr, error) {
		a, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		looked = a
		return a, err
	})
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	q := router.Query{Network: network, Dst: dst, Protocol: req.Protocol, Attrs: map[string]string{}}
	for key, value := range req.Attrs {
		q.Attrs[strings.ToLower(key)] = value
	}
	d, _ := rt.decide(ctx, q)
	if s.isTracker(dst.Host()) { // which is BitTorrent, to a rule that blocks that
		q.Protocol = torrentsProtocol
		if t, _ := rt.decide(ctx, q); t.Action == router.Block {
			d = t
		}
	}
	res := RouteResult{Why: d.Why, Rule: d.Rule, RuleTag: d.RuleTag}
	switch d.Action {
	case router.Block:
		res.Outbound = OutboundBlock
	case router.Direct:
		res.Outbound = OutboundDirect
	default:
		tag := cmp.Or(d.Outbound, rt.byDefault)
		res.Outbound = rt.to(tag, network).tag
		if rt.balancers[tag] != nil {
			res.Balancer = tag
		}
	}
	for _, a := range looked {
		res.Addresses = append(res.Addresses, a.String())
	}
	return res, nil
}
