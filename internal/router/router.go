// SPDX-License-Identifier: AGPL-3.0-or-later

// Package router decides what happens to a destination an application
// asks for: it goes through the tunnel (the connected profile's, or another
// profile's), it is reached directly, or it is refused.
//
// The decision is made from rules, looked at in order; the first that fits
// decides. A rule fits a destination by its name, by its address, by a list
// that holds either, by its port, by whether it is asked for over TCP or
// UDP, and by what the application speaks. Names and addresses are written
// as Xray writes them: "domain:example.com", "full:a.example.com",
// "keyword:google", "regexp:...", "geosite:cn", "geoip:ir", "geoip:!ru",
// "ext:file.dat:tag", and prefixes. Lists come with Novra: every country by
// its code ("ir", "cn", "ru"), with its addresses, the names under its
// top-level domains and the names v2fly lists for it, and "private", what
// is not on the internet at all.
//
// A name is compared with names and an address with addresses. Unless the
// settings ask for it (domain_strategy), nothing is looked up to tell:
// looking a name up from here would tell the local network every name that
// is asked for, and where names are answered falsely, would decide by a
// false answer. Where they ask, names are looked up through the tunnel.
package router

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/transport"
)

// An Action is what happens to a destination.
type Action string

const (
	// Tunnel sends the destination through a chain: the connected
	// profile's, or that of the profile a rule names.
	Tunnel Action = "tunnel"
	// Direct reaches it from this device's own network.
	Direct Action = "direct"
	// Block refuses it.
	Block Action = "block"
)

// Domain strategies: whether a destination given by name is looked up to
// be matched by address as well.
const (
	// AsIs never looks a name up (the default).
	AsIs = "as_is"
	// IPIfNonMatch looks a name up when no rule fits it as it is, and
	// asks the rules about its addresses.
	IPIfNonMatch = "ip_if_non_match"
	// IPOnDemand looks a name up as soon as a rule about addresses is
	// reached.
	IPOnDemand = "ip_on_demand"
)

// Protocols a rule can ask for: what the application speaks, as far as its
// first bytes tell.
var protocols = map[string]bool{"tls": true, "http": true, "quic": true, "bittorrent": true}

// Config is the routing section of the settings.
type Config struct {
	// Rules are looked at in order; the first that fits a destination
	// decides what happens to it.
	Rules []Rule `json:"rules,omitempty"`
	// Direct names lists whose destinations are reached directly. It is
	// looked at after Rules, and is the short way to write the rule
	// most people want: a country's code ("ir", "cn", "ru"), "private",
	// or a list of Lists. "iran" is "ir".
	Direct []string `json:"direct,omitempty"`
	// Lists are the user's own lists: a name, and the path of the file
	// that holds it.
	Lists map[string]string `json:"lists,omitempty"`
	// Default is what happens to a destination no rule fits: "tunnel"
	// if it is not said.
	Default Action `json:"default,omitempty"`
	// DomainStrategy is AsIs (the default), IPIfNonMatch or IPOnDemand.
	DomainStrategy string `json:"domain_strategy,omitempty"`
	// Geo says where the lists of geosite: and geoip: may be updated
	// from; without it they are those that come with Novra.
	Geo *GeoConfig `json:"geo,omitempty"`
}

// GeoConfig says where lists are updated from.
type GeoConfig struct {
	// SiteURL and IPURL are where a geosite.dat and a geoip.dat are
	// downloaded from.
	SiteURL string `json:"site_url,omitempty"`
	IPURL   string `json:"ip_url,omitempty"`
	// EveryH, if set, downloads them as often, in hours, while
	// connected; otherwise only when asked.
	EveryH int `json:"every_h,omitempty"`
}

// A Rule fits a destination that is one of the destinations it names (by
// Domain, DomainSuffix, IP or List; any destination if it names none), on
// one of its ports (any if it names none), over its network (either if it
// names none), speaking one of its protocols (any if it names none).
type Rule struct {
	// Domain are names: "full:NAME" fits NAME alone, "domain:NAME" it
	// and every name under it, "keyword:TEXT" every name holding TEXT,
	// "regexp:EXPR" every name EXPR matches, "geosite:TAG" (or
	// "geosite:TAG@ATTR", "@!ATTR") and "ext:FILE:TAG" the names of a
	// list. A name with no prefix fits as it is, as "full:" does (Xray
	// takes it for "keyword:"; an Xray routing that is imported is
	// written out with the prefixes).
	Domain []string `json:"domain,omitempty"`
	// DomainSuffix are names that fit themselves and every name under
	// them: "example.com" fits "www.example.com" too.
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	// IP are addresses and prefixes, "geoip:CC", "geoip:!CC" (every
	// address not in it), "geoip:private" and "ext:FILE:TAG".
	IP []string `json:"ip,omitempty"`
	// List are lists: of Novra's, or of Config.Lists.
	List []string `json:"list,omitempty"`
	// Port are ports and ranges of them: "443", "8000-8100".
	Port []string `json:"port,omitempty"`
	// Network is "tcp" or "udp".
	Network string `json:"network,omitempty"`
	// Protocol are what the application speaks: "tls", "http", "quic",
	// "bittorrent". It is known where its first bytes are read, through
	// the tunnel device.
	Protocol []string `json:"protocol,omitempty"`
	// Action is what happens to a destination the rule fits.
	Action Action `json:"action,omitempty"`
	// Outbound, with the action "tunnel" (or none), is a profile whose
	// chain the destination goes through, instead of the connected
	// profile's.
	Outbound string `json:"outbound,omitempty"`
}

// The limits are far above what is useful and keep a settings file from
// being a way to make the engine slow.
const (
	maxRules   = 256
	maxEntries = 4096
	// lookupTime bounds a lookup asked for by the domain strategy.
	lookupTime = 5 * time.Second
)

// Empty reports whether the section says nothing: everything goes through
// the tunnel.
func (c Config) Empty() bool {
	return len(c.Rules) == 0 && len(c.Direct) == 0 && (c.Default == "" || c.Default == Tunnel)
}

// Validate checks the section without reading the files it names.
func (c Config) Validate() error {
	_, err := c.compile(nil)
	return err
}

// GeoURL returns where a kind of list is downloaded from: where the
// section says, or geo.DefaultURL.
func (c Config) GeoURL(k geo.Kind) string {
	if g := c.Geo; g != nil {
		if k == geo.KindSite && g.SiteURL != "" {
			return g.SiteURL
		}
		if k == geo.KindIP && g.IPURL != "" {
			return g.IPURL
		}
	}
	return geo.DefaultURL(k)
}

// Outbounds returns the profiles the rules send destinations through, each
// once, in the order the rules name them.
func (c Config) Outbounds() []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if r.Outbound != "" && !seen[r.Outbound] {
			seen[r.Outbound] = true
			out = append(out, r.Outbound)
		}
	}
	return out
}

// knows reports whether name is a list of Novra's or of the section's.
func (c Config) knows(name string) bool {
	_, own := c.Lists[name]
	return own || Builtin(name)
}

// A Decision is what the router makes of a destination.
type Decision struct {
	Action Action
	// Outbound is the profile whose chain a destination sent through
	// the tunnel goes through: "" for the connected profile's.
	Outbound string
	// Why names what decided: "rule 2", "list ir", "default".
	Why string
}

// A Resolver looks a name up, for the domain strategy.
type Resolver func(ctx context.Context, name string) ([]netip.Addr, error)

// Options are what a router is made with besides the section.
type Options struct {
	// Geo is where the lists of geosite:, geoip:, ext: and of the
	// countries are read from.
	Geo geo.Files
}

// Router decides by a Config. It does not change once made, and may be
// asked from many goroutines.
type Router struct {
	rules    []rule
	fallback Action
	names    bool // a rule fits by name
	sniff    bool // a rule fits by protocol
	addrs    bool // a rule fits by address
	strategy string
	resolve  Resolver
}

// rule is a Rule ready to be asked.
type rule struct {
	why       string
	action    Action
	outbound  string
	network   string
	ports     [][2]uint16
	protocols map[string]bool
	// any is set when the rule names no destinations, and so fits all.
	any   bool
	names *domains
	addrs *List
	// notAddrs fit every address they do not hold: geoip:!CC.
	notAddrs []*List
}

func (r *rule) hasAddrs() bool {
	return r.addrs != nil && len(r.addrs.v4)+len(r.addrs.v6) > 0 || len(r.notAddrs) > 0
}

// New makes a router with the lists that come with Novra.
func New(c Config) (*Router, error) {
	return NewWith(c, Options{})
}

// NewWith makes a router, reading the lists the section names.
func NewWith(c Config, o Options) (*Router, error) {
	return c.compile(&o)
}

// WithResolver returns a router that decides as r does, and looks names
// up with resolve where the domain strategy asks for it.
func (r *Router) WithResolver(resolve Resolver) *Router {
	if r == nil {
		return nil
	}
	c := *r
	c.resolve = resolve
	return &c
}

// compile checks the section and, given the options to load lists with,
// makes the router of it.
func (c Config) compile(o *Options) (*Router, error) {
	r := &Router{fallback: Tunnel, strategy: AsIs}
	switch c.Default {
	case "":
	case Tunnel, Direct, Block:
		r.fallback = c.Default
	default:
		return nil, fmt.Errorf("default: %q is not tunnel, direct or block", c.Default)
	}
	switch c.DomainStrategy {
	case "", AsIs:
	case IPIfNonMatch, IPOnDemand:
		r.strategy = c.DomainStrategy
	default:
		return nil, fmt.Errorf("domain_strategy: %q is not %s, %s or %s", c.DomainStrategy, AsIs, IPIfNonMatch, IPOnDemand)
	}
	if g := c.Geo; g != nil {
		for _, u := range []string{g.SiteURL, g.IPURL} {
			if u != "" && !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
				return nil, fmt.Errorf("geo: %q is not an http or https address", u)
			}
		}
		if g.EveryH < 0 {
			return nil, errors.New("geo: every_h below zero")
		}
	}
	if len(c.Rules) > maxRules {
		return nil, fmt.Errorf("rules: more than %d", maxRules)
	}
	for name, path := range c.Lists {
		if _, err := cleanListName(name); err != nil {
			return nil, fmt.Errorf("lists: %w", err)
		}
		if Builtin(name) {
			return nil, fmt.Errorf("lists: %q is a list that comes with Novra", name)
		}
		if path == "" {
			return nil, fmt.Errorf("lists: %q has no file", name)
		}
	}

	// What the rules ask for is read first, so that each file is read
	// once.
	need := newNeeds()
	for i, in := range c.Rules {
		if err := in.check(c, need); err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	for _, name := range c.Direct {
		if !c.knows(name) {
			return nil, fmt.Errorf("direct: there is no list %q", name)
		}
		need.list(name)
	}
	if o == nil {
		return r, nil
	}
	got, err := need.load(c, o.Geo)
	if err != nil {
		return nil, err
	}

	for i, in := range c.Rules {
		out, err := in.compile(got)
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		out.why = "rule " + strconv.Itoa(i+1)
		r.rules = append(r.rules, out)
	}
	for _, name := range c.Direct {
		out := rule{why: "list " + canonical(name), action: Direct}
		got.addList(&out, name)
		r.rules = append(r.rules, out)
	}
	for i := range r.rules {
		rule := &r.rules[i]
		if rule.addrs != nil {
			rule.addrs.v4, rule.addrs.v6 = merge(rule.addrs.v4), merge(rule.addrs.v6)
		}
		if !rule.names.empty() {
			r.names = true
		}
		if len(rule.protocols) > 0 {
			r.sniff = true
		}
		if rule.hasAddrs() {
			r.addrs = true
		}
	}
	return r, nil
}

// check reads a rule's form, and notes the lists it names.
func (in Rule) check(c Config, need *needs) error {
	switch in.Action {
	case Tunnel, Direct, Block:
	case "":
		if in.Outbound == "" {
			return errors.New("action: missing")
		}
	default:
		return fmt.Errorf("action: %q is not tunnel, direct or block", in.Action)
	}
	if in.Outbound != "" {
		if in.Action != "" && in.Action != Tunnel {
			return fmt.Errorf("outbound: a destination is sent through another profile's chain with the action tunnel, not %s", in.Action)
		}
		if _, err := cleanListName(in.Outbound); err != nil {
			return fmt.Errorf("outbound: %q is not a profile's ID", in.Outbound)
		}
	}
	switch in.Network {
	case "", "tcp", "udp":
	default:
		return fmt.Errorf("network: %q is not tcp or udp", in.Network)
	}
	for _, p := range in.Protocol {
		if !protocols[p] {
			return fmt.Errorf("protocol: %q is not tls, http, quic or bittorrent", p)
		}
	}
	if len(in.Domain)+len(in.DomainSuffix)+len(in.IP)+len(in.List)+len(in.Port)+len(in.Protocol) > maxEntries {
		return fmt.Errorf("more than %d entries; a list in a file has room for more", maxEntries)
	}
	if len(in.Domain)+len(in.DomainSuffix)+len(in.IP)+len(in.List) == 0 &&
		len(in.Port) == 0 && in.Network == "" && len(in.Protocol) == 0 {
		return errors.New("the rule names nothing; what no rule fits is decided by default")
	}
	for _, entry := range in.Domain {
		if err := need.domain(entry); err != nil {
			return fmt.Errorf("domain: %w", err)
		}
	}
	for _, name := range in.DomainSuffix {
		if _, err := cleanName(name); err != nil {
			return fmt.Errorf("domain_suffix: %w", err)
		}
	}
	for _, entry := range in.IP {
		if err := need.ip(entry); err != nil {
			return fmt.Errorf("ip: %w", err)
		}
	}
	for _, name := range in.List {
		if !c.knows(name) {
			return fmt.Errorf("list: there is no list %q", name)
		}
		need.list(name)
	}
	for _, text := range in.Port {
		if _, err := parsePorts(text); err != nil {
			return fmt.Errorf("port: %w", err)
		}
	}
	return nil
}

// compile makes a checked rule ready to be asked.
func (in Rule) compile(got *loaded) (rule, error) {
	out := rule{action: in.Action, outbound: in.Outbound, network: in.Network, names: &domains{}, addrs: &List{}}
	if out.action == "" {
		out.action = Tunnel
	}
	if len(in.Protocol) > 0 {
		out.protocols = map[string]bool{}
		for _, p := range in.Protocol {
			out.protocols[p] = true
		}
	}
	if len(in.Domain)+len(in.DomainSuffix)+len(in.IP)+len(in.List) == 0 {
		out.any = true
	}
	for _, entry := range in.Domain {
		if err := got.addDomain(&out, entry); err != nil {
			return rule{}, fmt.Errorf("domain: %w", err)
		}
	}
	for _, name := range in.DomainSuffix {
		clean, _ := cleanName(name)
		out.names.addSuffix(clean)
	}
	for _, entry := range in.IP {
		if err := got.addIP(&out, entry); err != nil {
			return rule{}, fmt.Errorf("ip: %w", err)
		}
	}
	for _, name := range in.List {
		got.addList(&out, name)
	}
	for _, text := range in.Port {
		ports, _ := parsePorts(text)
		out.ports = append(out.ports, ports)
	}
	return out, nil
}

// parsePorts reads "443" or "8000-8100".
func parsePorts(s string) ([2]uint16, error) {
	first, last, ranged := strings.Cut(s, "-")
	if !ranged {
		last = first
	}
	a, errA := strconv.ParseUint(strings.TrimSpace(first), 10, 16)
	b, errB := strconv.ParseUint(strings.TrimSpace(last), 10, 16)
	if errA != nil || errB != nil || a == 0 || a > b {
		return [2]uint16{}, fmt.Errorf("%q is neither a port nor a range of ports", s)
	}
	return [2]uint16{uint16(a), uint16(b)}, nil
}

// cleanListName checks the name of a list of the user's, or a profile's
// ID.
func cleanListName(name string) (string, error) {
	if name == "" || len(name) > 64 {
		return "", fmt.Errorf("%q: the name of a list has 1 to 64 characters", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return "", fmt.Errorf("%q: the name of a list is made of a-z, 0-9, - and _", name)
		}
	}
	return name, nil
}

// Names reports whether any rule fits destinations by name. An ingress
// that is given addresses only can find the name in what the application
// sends first, and need not look when no rule asks.
func (r *Router) Names() bool { return r != nil && r.names }

// Sniffs reports whether an ingress given addresses only should read what
// an application sends first: for the name it wants, or for what it
// speaks.
func (r *Router) Sniffs() bool { return r != nil && (r.names || r.sniff) }

// Protocols reports whether any rule fits by what an application speaks,
// which is read from what it sends first even where its name is given.
func (r *Router) Protocols() bool { return r != nil && r.sniff }

// Looks reports whether the router looks names up, given a way to: where
// the domain strategy asks for it and a rule fits by address.
func (r *Router) Looks() bool { return r != nil && r.strategy != AsIs && r.addrs }

// A Query is a destination to decide about.
type Query struct {
	// Network is "tcp" or "udp".
	Network string
	Dst     transport.Address
	// Name is the name the application gave, from what it sent, for a
	// destination known by its address.
	Name string
	// Protocol is what the application speaks, where that is known:
	// "tls", "http", "quic", "bittorrent".
	Protocol string
}

// Route decides what happens to dst, asked for over network ("tcp" or
// "udp"). A nil router sends everything through the tunnel.
func (r *Router) Route(network string, dst transport.Address) Decision {
	return r.Decide(context.Background(), Query{Network: network, Dst: dst})
}

// RouteNamed decides like Route for a destination known by its address
// and, from what the application sent, by its name as well: a rule fits if
// it fits either.
func (r *Router) RouteNamed(network string, dst transport.Address, name string) Decision {
	return r.Decide(context.Background(), Query{Network: network, Dst: dst, Name: name})
}

// Decide decides what happens to a destination. A lookup the domain
// strategy asks for takes at most a few seconds of ctx's time.
func (r *Router) Decide(ctx context.Context, q Query) Decision {
	if r == nil {
		return Decision{Action: Tunnel, Why: "default"}
	}
	addr, isAddr := q.Dst.IP()
	name := q.Name
	if !isAddr {
		name = q.Dst.Host()
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	port := q.Dst.Port()

	var looked bool
	var found []netip.Addr
	lookup := func() []netip.Addr {
		if !looked {
			looked = true
			if r.resolve != nil && !isAddr && name != "" {
				lctx, cancel := context.WithTimeout(ctx, lookupTime)
				found, _ = r.resolve(lctx, name)
				cancel()
			}
		}
		return found
	}
	decided := func(rule *rule) Decision {
		return Decision{Action: rule.action, Outbound: rule.outbound, Why: rule.why}
	}
	for i := range r.rules {
		rule := &r.rules[i]
		if !rule.admits(q.Network, port, q.Protocol) {
			continue
		}
		if rule.any || isAddr && rule.fitsAddr(addr) || name != "" && rule.names.has(name) {
			return decided(rule)
		}
		if r.strategy == IPOnDemand && !isAddr && rule.hasAddrs() {
			for _, a := range lookup() {
				if rule.fitsAddr(a) {
					return decided(rule)
				}
			}
		}
	}
	if r.strategy == IPIfNonMatch && !isAddr && r.addrs {
		if addrs := lookup(); len(addrs) > 0 {
			for i := range r.rules {
				rule := &r.rules[i]
				if !rule.admits(q.Network, port, q.Protocol) || !rule.hasAddrs() {
					continue
				}
				for _, a := range addrs {
					if rule.fitsAddr(a) {
						return decided(rule)
					}
				}
			}
		}
	}
	return Decision{Action: r.fallback, Why: "default"}
}

// admits reports whether the network, port and protocol are the rule's.
func (r *rule) admits(network string, port uint16, protocol string) bool {
	if r.network != "" && r.network != network {
		return false
	}
	if len(r.protocols) > 0 && !r.protocols[protocol] {
		return false
	}
	if len(r.ports) > 0 {
		for _, p := range r.ports {
			if port >= p[0] && port <= p[1] {
				return true
			}
		}
		return false
	}
	return true
}

func (r *rule) fitsAddr(addr netip.Addr) bool {
	if r.addrs != nil && r.addrs.HasAddr(addr) {
		return true
	}
	for _, l := range r.notAddrs {
		if !l.HasAddr(addr) {
			return true
		}
	}
	return false
}

// Names is a set of names, as a list of sites holds them.
type Names struct{ d domains }

// NewNames makes a set of a list's entries.
func NewNames(list []geo.Domain) (*Names, error) {
	n := &Names{}
	for _, e := range list {
		if err := n.d.add(e); err != nil {
			return nil, err
		}
	}
	return n, nil
}

// Has reports whether name is in the set.
func (n *Names) Has(name string) bool {
	return n.d.has(strings.TrimSuffix(strings.ToLower(name), "."))
}

// domains is a set of names as Xray's rules hold them.
type domains struct {
	full    map[string]struct{}
	suffix  map[string]struct{}
	keyword []string
	regex   []*regexp.Regexp
}

func (d *domains) empty() bool {
	return d == nil || len(d.full)+len(d.suffix)+len(d.keyword)+len(d.regex) == 0
}

func (d *domains) addFull(name string) {
	if d.full == nil {
		d.full = map[string]struct{}{}
	}
	d.full[name] = struct{}{}
}

func (d *domains) addSuffix(name string) {
	if d.suffix == nil {
		d.suffix = map[string]struct{}{}
	}
	d.suffix[name] = struct{}{}
}

// add puts an entry of a list into the set.
func (d *domains) add(e geo.Domain) error {
	value := strings.ToLower(strings.TrimSuffix(e.Value, "."))
	switch e.Type {
	case geo.Full:
		d.addFull(value)
	case geo.Suffix:
		d.addSuffix(value)
	case geo.Plain:
		d.keyword = append(d.keyword, value)
	case geo.Regex:
		re, err := regexp.Compile(e.Value)
		if err != nil {
			return fmt.Errorf("regexp %q: %w", e.Value, err)
		}
		d.regex = append(d.regex, re)
	}
	return nil
}

// has reports whether name, in lower case without a dot at its end, is in
// the set.
func (d *domains) has(name string) bool {
	if d == nil {
		return false
	}
	if _, ok := d.full[name]; ok {
		return true
	}
	if len(d.suffix) > 0 {
		for n := name; ; {
			if _, ok := d.suffix[n]; ok {
				return true
			}
			dot := strings.IndexByte(n, '.')
			if dot < 0 {
				break
			}
			n = n[dot+1:]
		}
	}
	for _, k := range d.keyword {
		if strings.Contains(name, k) {
			return true
		}
	}
	for _, re := range d.regex {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}
