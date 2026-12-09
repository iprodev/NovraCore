// SPDX-License-Identifier: AGPL-3.0-or-later

// Package router decides what happens to a destination an application
// asks for: it goes through the tunnel, it is reached directly, or it is
// refused.
//
// The decision is made from rules, looked at in order; the first that fits
// decides. A rule fits a destination by its name, by its address, by a list
// that holds either, by its port and by whether it is asked for over TCP or
// UDP. Two lists come with Novra: the destinations inside Iran, which
// banks and public services there want to be reached from, and the
// destinations that are not on the internet at all.
//
// A name is compared with names and an address with addresses, and nothing
// is looked up to tell: a rule about addresses does not fit a destination
// given by name. Looking the name up from here would tell the local
// network every name that is asked for, and where names are answered
// falsely, would decide by a false answer.
package router

import (
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/iprodev/novracore/internal/transport"
)

// An Action is what happens to a destination.
type Action string

const (
	// Tunnel sends the destination through the chain.
	Tunnel Action = "tunnel"
	// Direct reaches it from this device's own network.
	Direct Action = "direct"
	// Block refuses it.
	Block Action = "block"
)

// Config is the routing section of the settings.
type Config struct {
	// Rules are looked at in order; the first that fits a destination
	// decides what happens to it.
	Rules []Rule `json:"rules,omitempty"`
	// Direct names lists whose destinations are reached directly. It is
	// looked at after Rules, and is the short way to write the rule
	// most people want: "iran", "private", or a list of Lists.
	Direct []string `json:"direct,omitempty"`
	// Lists are the user's own lists: a name, and the path of the file
	// that holds it.
	Lists map[string]string `json:"lists,omitempty"`
	// Default is what happens to a destination no rule fits: "tunnel"
	// if it is not said.
	Default Action `json:"default,omitempty"`
}

// A Rule fits a destination that is one of the destinations it names (by
// Domain, DomainSuffix, IP or List; any destination if it names none), on
// one of its ports (any if it names none), over its network (either if it
// names none).
type Rule struct {
	// Domain are names that fit as they are.
	Domain []string `json:"domain,omitempty"`
	// DomainSuffix are names that fit themselves and every name under
	// them: "example.com" fits "www.example.com" too.
	DomainSuffix []string `json:"domain_suffix,omitempty"`
	// IP are addresses and prefixes.
	IP []string `json:"ip,omitempty"`
	// List are lists: of Novra's, or of Config.Lists.
	List []string `json:"list,omitempty"`
	// Port are ports and ranges of them: "443", "8000-8100".
	Port []string `json:"port,omitempty"`
	// Network is "tcp" or "udp".
	Network string `json:"network,omitempty"`
	// Action is what happens to a destination the rule fits.
	Action Action `json:"action"`
}

// The limits are far above what is useful and keep a settings file from
// being a way to make the engine slow.
const (
	maxRules   = 256
	maxEntries = 4096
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

// knows reports whether name is a list of Novra's or of the section's.
func (c Config) knows(name string) bool {
	_, own := c.Lists[name]
	return own || Builtin(name)
}

// A Decision is what the router makes of a destination.
type Decision struct {
	Action Action
	// Why names what decided: "rule 2", "list iran", "default".
	Why string
}

// Router decides by a Config. It does not change once made, and may be
// asked from many goroutines.
type Router struct {
	rules    []rule
	fallback Action
	names    bool
}

// rule is a Rule ready to be asked.
type rule struct {
	why     string
	action  Action
	network string
	ports   [][2]uint16
	// any is set when the rule names no destinations, and so fits all.
	any    bool
	exact  map[string]struct{}
	suffix *List
	lists  []*List
}

// New makes a router, reading the lists the section names.
func New(c Config) (*Router, error) {
	return c.compile(func(name string) (*List, error) {
		if path, ok := c.Lists[name]; ok {
			return LoadList(path)
		}
		return builtin[name]()
	})
}

// compile checks the section and, given a way to load lists, makes the
// router of it.
func (c Config) compile(load func(name string) (*List, error)) (*Router, error) {
	r := &Router{fallback: Tunnel}
	switch c.Default {
	case "":
	case Tunnel, Direct, Block:
		r.fallback = c.Default
	default:
		return nil, fmt.Errorf("default: %q is not tunnel, direct or block", c.Default)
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
	loaded := make(map[string]*List)
	list := func(name string) (*List, error) {
		if !c.knows(name) {
			return nil, fmt.Errorf("there is no list %q", name)
		}
		if load == nil {
			return nil, nil
		}
		if l, ok := loaded[name]; ok {
			return l, nil
		}
		l, err := load(name)
		if err != nil {
			return nil, fmt.Errorf("list %q: %w", name, err)
		}
		loaded[name] = l
		return l, nil
	}

	for i, in := range c.Rules {
		out, err := in.compile(list)
		if err != nil {
			return nil, fmt.Errorf("rules[%d]: %w", i, err)
		}
		out.why = "rule " + strconv.Itoa(i+1)
		r.rules = append(r.rules, out)
	}
	for _, name := range c.Direct {
		l, err := list(name)
		if err != nil {
			return nil, fmt.Errorf("direct: %w", err)
		}
		r.rules = append(r.rules, rule{why: "list " + name, action: Direct, lists: []*List{l}})
	}
	for _, rule := range r.rules {
		if len(rule.exact) > 0 || rule.suffix != nil && len(rule.suffix.names) > 0 {
			r.names = true
		}
		for _, l := range rule.lists {
			if l != nil && len(l.names) > 0 {
				r.names = true
			}
		}
	}
	return r, nil
}

func (in Rule) compile(list func(name string) (*List, error)) (rule, error) {
	out := rule{action: in.Action, network: in.Network}
	switch in.Action {
	case Tunnel, Direct, Block:
	case "":
		return rule{}, errors.New("action: missing")
	default:
		return rule{}, fmt.Errorf("action: %q is not tunnel, direct or block", in.Action)
	}
	switch in.Network {
	case "", "tcp", "udp":
	default:
		return rule{}, fmt.Errorf("network: %q is not tcp or udp", in.Network)
	}
	if len(in.Domain)+len(in.DomainSuffix)+len(in.IP)+len(in.List)+len(in.Port) > maxEntries {
		return rule{}, fmt.Errorf("more than %d entries; a list in a file has room for more", maxEntries)
	}
	if len(in.Domain)+len(in.DomainSuffix)+len(in.IP)+len(in.List) == 0 {
		if len(in.Port) == 0 && in.Network == "" {
			return rule{}, errors.New("the rule names nothing; what no rule fits is decided by default")
		}
		out.any = true
	}
	for _, name := range in.Domain {
		clean, err := cleanName(name)
		if err != nil {
			return rule{}, fmt.Errorf("domain: %w", err)
		}
		if out.exact == nil {
			out.exact = make(map[string]struct{})
		}
		out.exact[clean] = struct{}{}
	}
	if len(in.DomainSuffix)+len(in.IP) > 0 {
		out.suffix = &List{names: make(map[string]struct{})}
	}
	for _, name := range in.DomainSuffix {
		clean, err := cleanName(name)
		if err != nil {
			return rule{}, fmt.Errorf("domain_suffix: %w", err)
		}
		out.suffix.names[clean] = struct{}{}
	}
	for _, text := range in.IP {
		prefix, ok := parsePrefix(text)
		if !ok {
			return rule{}, fmt.Errorf("ip: %q is neither an address nor a prefix", text)
		}
		s := span{first: prefix.Addr(), last: lastOf(prefix)}
		if s.first.Is4() {
			out.suffix.v4 = append(out.suffix.v4, s)
		} else {
			out.suffix.v6 = append(out.suffix.v6, s)
		}
	}
	if out.suffix != nil {
		out.suffix.v4, out.suffix.v6 = merge(out.suffix.v4), merge(out.suffix.v6)
	}
	for _, name := range in.List {
		l, err := list(name)
		if err != nil {
			return rule{}, fmt.Errorf("list: %w", err)
		}
		out.lists = append(out.lists, l)
	}
	for _, text := range in.Port {
		ports, err := parsePorts(text)
		if err != nil {
			return rule{}, fmt.Errorf("port: %w", err)
		}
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

// cleanListName checks the name of a list of the user's.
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

// Route decides what happens to dst, asked for over network ("tcp" or
// "udp"). A nil router sends everything through the tunnel.
func (r *Router) Route(network string, dst transport.Address) Decision {
	if r == nil {
		return Decision{Action: Tunnel, Why: "default"}
	}
	addr, isAddr := dst.IP()
	name := ""
	if !isAddr {
		name = strings.TrimSuffix(strings.ToLower(dst.Host()), ".")
	}
	for i := range r.rules {
		if r.rules[i].fits(network, name, addr, isAddr, dst.Port()) {
			return Decision{Action: r.rules[i].action, Why: r.rules[i].why}
		}
	}
	return Decision{Action: r.fallback, Why: "default"}
}

// RouteNamed decides like Route for a destination known by its address
// and, from what the application sent, by its name as well: a rule fits if
// it fits either.
func (r *Router) RouteNamed(network string, dst transport.Address, name string) Decision {
	if r == nil {
		return Decision{Action: Tunnel, Why: "default"}
	}
	addr, isAddr := dst.IP()
	if !isAddr || name == "" {
		return r.Route(network, dst)
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for i := range r.rules {
		rule := &r.rules[i]
		if rule.fits(network, "", addr, true, dst.Port()) || rule.fits(network, name, netip.Addr{}, false, dst.Port()) {
			return Decision{Action: rule.action, Why: rule.why}
		}
	}
	return Decision{Action: r.fallback, Why: "default"}
}

func (r *rule) fits(network, name string, addr netip.Addr, isAddr bool, port uint16) bool {
	if r.network != "" && r.network != network {
		return false
	}
	if len(r.ports) > 0 {
		in := false
		for _, p := range r.ports {
			if port >= p[0] && port <= p[1] {
				in = true
				break
			}
		}
		if !in {
			return false
		}
	}
	if r.any {
		return true
	}
	if isAddr {
		if r.suffix != nil && r.suffix.HasAddr(addr) {
			return true
		}
		for _, l := range r.lists {
			if l != nil && l.HasAddr(addr) {
				return true
			}
		}
		return false
	}
	if _, ok := r.exact[name]; ok {
		return true
	}
	if r.suffix != nil && r.suffix.HasName(name) {
		return true
	}
	for _, l := range r.lists {
		if l != nil && l.HasName(name) {
			return true
		}
	}
	return false
}
