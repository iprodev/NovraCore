// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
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
// proxy — and what no rule fits goes to Default.
type Routing struct {
	// Rules are looked at in order; the first that fits decides. They
	// are written as the client's are (domain, domain_suffix, ip, list,
	// port, network, protocol), with "outbound" naming where to; their
	// "action" is not used.
	Rules []RoutingRule `json:"rules,omitempty"`
	// Default is where a destination no rule fits goes: "direct" if not
	// given, "block", or an outbound's tag.
	Default string `json:"default,omitempty"`
	// DomainStrategy is "as_is" (the default), "ip_if_non_match" or
	// "ip_on_demand": whether a name is looked up for rules by address.
	DomainStrategy string `json:"domain_strategy,omitempty"`
	// Lists are lists of the operator's own: a name, and the file.
	Lists map[string]string `json:"lists,omitempty"`
	// Outbounds are the proxies rules may send destinations to.
	Outbounds []Outbound `json:"outbounds,omitempty"`

	// torrentsAllowed says that it was read with "torrents": "allow".
	torrentsAllowed bool
}

// UnmarshalJSON reads a routing. Servers of core v0.92 and v0.93 said of BitTorrent
// apart from the rules whether it is blocked ("torrents": "block" or "allow"); where it
// is, a rule says so now.
func (r *Routing) UnmarshalJSON(b []byte) error {
	type fields Routing
	var read struct {
		fields
		Torrents string `json:"torrents"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&read); err != nil {
		return err
	}
	*r = Routing(read.fields)
	switch read.Torrents {
	case "":
	case OutboundBlock:
		r.blockTorrents()
	case "allow":
		r.torrentsAllowed = true
	default:
		return errors.New("torrents: want block or allow")
	}
	return nil
}

// plain reports whether r has nothing that says where a destination goes: all
// are reached directly.
func (r *Routing) plain() bool {
	return r == nil || len(r.Rules) == 0 && len(r.Outbounds) == 0 && len(r.Lists) == 0 &&
		(r.Default == "" || r.Default == OutboundDirect) && r.DomainStrategy == ""
}

// RoutingRule is a rule of a routing: what it fits (domain, domain_suffix,
// ip, list, port, network, protocol) and its outbound.
type RoutingRule = router.Rule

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
	known := func(tag string) bool { return tag == "" || tags[tag] }
	for i, rule := range r.Rules {
		if rule.Outbound == "" {
			return fmt.Errorf("routing: rules[%d]: outbound: where what it fits goes (direct, block, or an outbound's tag)", i)
		}
		if !known(rule.Outbound) {
			return fmt.Errorf("routing: rules[%d]: there is no outbound %q", i, rule.Outbound)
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
	c := router.Config{DomainStrategy: r.DomainStrategy, Lists: r.Lists, Default: router.Direct}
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
	outbounds map[string]*pool
	// protocols says that what an application speaks has to be known before its
	// destination is reached (waitsFor).
	protocols bool
	// fallback is the outbound of what no rule fits, if a proxy.
	fallback string
	// ways are the outbounds the QUIC connections of each device go to, by their
	// tags; who names the user and the device a stream is of.
	ways *router.Ways[string]
	who  func(ctx context.Context) (user, device string)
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
	out := &routes{router: rt, outbounds: map[string]*pool{}, ways: &router.Ways[string]{}}
	if d := r.Default; d != "" && d != OutboundDirect && d != OutboundBlock {
		out.fallback = d
	}
	for _, o := range r.Outbounds {
		out.outbounds[o.Tag] = newPool(o, keep)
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

func (r *routes) Names() bool     { return r.router.Names() }
func (r *routes) Protocols() bool { return r.protocols }

var (
	// errBlocked is a destination the routing refuses.
	errBlocked = errors.New("blocked by the routing")
	// errWhichWay is a QUIC connection that goes on in another flow, to where some
	// go one way and some another: it stays on the port it had.
	errWhichWay = errors.New("a QUIC connection goes on, and which way it went is not known")
)

func (r *routes) Decide(ctx context.Context, network string, dst transport.Address, name, protocol string) (relay.Outbound, error) {
	tag, err := r.where(ctx, router.Query{Network: network, Dst: dst, Name: name, Protocol: protocol})
	if err != nil {
		return nil, err
	}
	return r.outbound(tag)
}

func (r *routes) DecideQUIC(ctx context.Context, dst transport.Address, name string) (relay.Outbound, func() func(), error) {
	tag, err := r.where(ctx, router.Query{Network: "udp", Dst: dst, Name: name, Protocol: "quic"})
	if err != nil {
		return nil, nil, err
	}
	return r.outboundQUIC(ctx, dst, tag)
}

func (r *routes) ContinueQUIC(ctx context.Context, dst transport.Address) (out relay.Outbound, opened func() func(), known bool, err error) {
	switch tag, different := r.ways.Of(r.deviceTo(ctx, dst)); different {
	case 0:
		return nil, nil, false, nil
	case 1:
		out, opened, err = r.outboundQUIC(ctx, dst, tag)
		return out, opened, true, err
	}
	return nil, nil, true, errWhichWay
}

// outboundQUIC returns the outbound of a tag for a flow of QUIC to dst, and what has it
// remembered while that is open.
func (r *routes) outboundQUIC(ctx context.Context, dst transport.Address, tag string) (relay.Outbound, func() func(), error) {
	out, err := r.outbound(tag)
	if err != nil {
		return nil, nil, err
	}
	device, at := r.deviceTo(ctx, dst)
	return out, func() func() { return r.ways.Took(device, at, tag) }, nil
}

// deviceTo returns what the ways of the device a stream is of are kept under, and dst, an
// address, as they have it.
func (r *routes) deviceTo(ctx context.Context, dst transport.Address) (device string, at netip.AddrPort) {
	if r.who != nil {
		user, its := r.who(ctx)
		device = user + "\x00" + its
	}
	ip, _ := dst.IP()
	return device, netip.AddrPortFrom(ip.Unmap(), dst.Port())
}

// where returns the tag of the outbound the rules send q to, or an error where they
// refuse it.
func (r *routes) where(ctx context.Context, q router.Query) (tag string, err error) {
	switch d := r.router.Decide(ctx, q); d.Action {
	case router.Block:
		return "", errBlocked
	case router.Tunnel:
		if d.Outbound == "" {
			return r.fallback, nil
		}
		return d.Outbound, nil
	}
	return OutboundDirect, nil
}

// outbound returns the outbound of a tag, nil for the server's own network.
func (r *routes) outbound(tag string) (relay.Outbound, error) {
	if tag == OutboundDirect {
		return nil, nil
	}
	if p := r.outbounds[tag]; p != nil {
		return p, nil
	}
	return nil, fmt.Errorf("no outbound %q", tag)
}

// pool is an outbound: its servers, taken in turn.
type pool struct {
	o      Outbound
	keep   func(*net.UDPConn) error
	next   atomic.Uint64
	mu     sync.Mutex
	failed map[string]time.Time
}

func newPool(o Outbound, keep func(*net.UDPConn) error) *pool {
	return &pool{o: o, keep: keep, failed: map[string]time.Time{}}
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

func (p *pool) result(server string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		delete(p.failed, server)
		return
	}
	var de *transport.DialError
	if !errors.As(err, &de) { // the proxy's own refusal is no failure of it
		p.failed[server] = time.Now()
	}
}

func (p *pool) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	var last error
	for _, server := range p.order() {
		var conn net.Conn
		var err error
		if p.o.Type == OutboundHTTP {
			conn, err = httpConnect(ctx, server, p.o.Username, p.o.Password, dst)
		} else {
			conn, err = (&socks5.Client{Server: server, Username: p.o.Username, Password: p.o.Password}).DialStream(ctx, dst)
		}
		p.result(server, err)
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

func (p *pool) DialPacket(ctx context.Context, dst transport.Address) (net.Conn, error) {
	if p.o.Type == OutboundHTTP {
		return nil, fmt.Errorf("outbound %s: an HTTP proxy carries no UDP", p.o.Tag)
	}
	var last error
	for _, server := range p.order() {
		conn, err := (&socks5.Client{Server: server, Username: p.o.Username, Password: p.o.Password, Keep: p.keep}).DialPacket(ctx, dst)
		p.result(server, err)
		if err == nil {
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, fmt.Errorf("outbound %s: %w", p.o.Tag, last)
}

// httpConnect reaches dst through an HTTP proxy with CONNECT.
func httpConnect(ctx context.Context, server, user, password string, dst transport.Address) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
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
		return nil, &transport.DialError{Code: code, Err: fmt.Errorf("the proxy answered %s", resp.Status)}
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
	// Routing, if given, is asked instead of the server's own: a routing
	// not saved yet.
	Routing *Routing `json:"routing,omitempty"`
}

// RouteResult is where a destination goes.
type RouteResult struct {
	// Outbound is "direct", "block", or the tag of a proxy.
	Outbound string `json:"outbound"`
	// Why names what decided: "rule 2", "default".
	Why string `json:"why"`
	// Rule is the number of the rule that decided, from 1; 0 for none.
	Rule int `json:"rule,omitempty"`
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
	var looked []netip.Addr
	r := rt.router.WithResolver(func(ctx context.Context, name string) ([]netip.Addr, error) {
		a, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		looked = a
		return a, err
	})
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	d := r.Decide(ctx, router.Query{Network: network, Dst: dst})
	if s.isTracker(dst.Host()) { // which is BitTorrent, to a rule that blocks that
		if t := r.Decide(ctx, router.Query{Network: network, Dst: dst, Protocol: torrentsProtocol}); t.Action == router.Block {
			d = t
		}
	}
	res := RouteResult{Why: d.Why}
	switch d.Action {
	case router.Block:
		res.Outbound = OutboundBlock
	case router.Direct:
		res.Outbound = OutboundDirect
	default:
		res.Outbound = d.Outbound
		if res.Outbound == "" {
			res.Outbound = rt.fallback
		}
	}
	if n, ok := strings.CutPrefix(d.Why, "rule "); ok {
		res.Rule, _ = strconv.Atoi(n)
	}
	for _, a := range looked {
		res.Addresses = append(res.Addresses, a.String())
	}
	return res, nil
}
