// SPDX-License-Identifier: AGPL-3.0-or-later

// Package places is where WARP is looked for: the names, addresses and ports a
// search goes by. How it looks is in the code; what it looks with changes from
// one week and one network to the next, and comes from where it can be changed:
// from the user, else from what comes with Novra (initial.json). Never from a
// server or its panel, unlike what the ways through a CDN go by (package
// hellos): WARP is no server's.
package places

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/iprodev/novracore/hellos"
)

// Kind is one of WARP's tunnels.
type Kind string

const (
	HTTP3     Kind = "http3" // MASQUE over QUIC
	HTTP2     Kind = "http2" // MASQUE over TCP
	WireGuard Kind = "wireguard"
)

// Lists are what one source sets; what it leaves out the next one does.
type Lists struct {
	// Names are the server names the tunnel over HTTP/2 shows, in the order
	// they are tried in: an endpoint is known by its key, and answers to any.
	Names []string `json:"names,omitempty"`
	// HTTP3, HTTP2 and WireGuard are where each of WARP's tunnels is looked
	// for.
	HTTP3     Places `json:"http3,omitzero"`
	HTTP2     Places `json:"http2,omitzero"`
	WireGuard Places `json:"wireguard,omitzero"`
	// API are where the registration API is asked, one after another until one
	// answers: a name, or a name at an address of it, name@address.
	API []string `json:"api,omitempty"`
	// Resolvers are asked through a tunnel, one after another, whether it
	// carries anything: addresses alone.
	Resolvers []string `json:"resolvers,omitempty"`
	// Fill is the server a tunnel's first bytes come from, by which it is told
	// whether it carries: one that answers as Cloudflare's speed test does.
	Fill string `json:"fill,omitempty"`
}

// Places are the endpoints of one tunnel.
type Places struct {
	// Addresses are IP addresses, some with a port of their own, and ranges.
	Addresses []string `json:"addresses,omitempty"`
	// Ports are those an address without one is tried on.
	Ports []int `json:"ports,omitempty"`
}

// Most of each there may be.
const (
	MostNames     = 32
	MostAddresses = 256
	MostPorts     = 128
	MostOther     = 16
)

// Of returns where the tunnel k is looked for.
func (l Lists) Of(k Kind) Places {
	switch k {
	case HTTP3:
		return l.HTTP3
	case HTTP2:
		return l.HTTP2
	}
	return l.WireGuard
}

// Validate says what is wrong with l, if anything.
func (l Lists) Validate() error {
	if len(l.Names) > MostNames {
		return fmt.Errorf("names: at most %d", MostNames)
	}
	for _, n := range l.Names {
		if err := hellos.CheckName(n); err != nil {
			return fmt.Errorf("names: %w", err)
		}
	}
	for _, k := range []Kind{HTTP3, HTTP2, WireGuard} {
		if err := l.Of(k).validate(); err != nil {
			return fmt.Errorf("%s: %w", k, err)
		}
	}
	if len(l.API) > MostOther || len(l.Resolvers) > MostOther {
		return fmt.Errorf("api, resolvers: at most %d", MostOther)
	}
	for _, r := range l.API {
		if _, err := ParseRoute(r); err != nil {
			return fmt.Errorf("api: %w", err)
		}
	}
	for _, r := range l.Resolvers {
		if _, err := netip.ParseAddr(r); err != nil {
			return fmt.Errorf("resolvers: %q is not an IP address", r)
		}
	}
	if l.Fill != "" {
		if u, err := url.Parse(l.Fill); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("fill: %q is not an http or https address with no query", l.Fill)
		}
	}
	return nil
}

func (p Places) validate() error {
	if len(p.Addresses) > MostAddresses || len(p.Ports) > MostPorts {
		return fmt.Errorf("at most %d addresses and %d ports", MostAddresses, MostPorts)
	}
	for _, a := range p.Addresses {
		if _, err := parse(a); err != nil {
			return fmt.Errorf("addresses: %w", err)
		}
	}
	for _, port := range p.Ports {
		if port < 1 || port > 65535 {
			return fmt.Errorf("ports: %d: a port is from 1 to 65535", port)
		}
	}
	return nil
}

// place is one of Places.Addresses: a range, of one address or more, and its own
// port, if it has one.
type place struct {
	at   netip.Prefix
	port uint16
}

func parse(s string) (place, error) {
	if at, err := netip.ParseAddrPort(s); err == nil && at.Port() != 0 && at.Addr().Zone() == "" {
		return place{netip.PrefixFrom(at.Addr().Unmap(), at.Addr().Unmap().BitLen()), at.Port()}, nil
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return place{netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()), 0}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return place{p.Masked(), 0}, nil
	}
	return place{}, fmt.Errorf("%q is not an address, an address with a port, or a range", s)
}

// one is an address of pl, at random where it is a range.
func (pl place) one() netip.Addr {
	first, bits := pl.at.Addr(), pl.at.Bits()
	b := first.AsSlice()
	for i := bits; i < 8*len(b); i++ {
		b[i/8] |= byte(rand.IntN(2)) << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// tries is how often an address of a range is picked for a port, those picked
// before having been had, until the range is taken to have no other.
const tries = 32

// next is an endpoint of pl that is not among had: on its own port, or on one of
// ports, the one whose turn it is first.
func (pl place) next(ports []int, turn int, had map[netip.AddrPort]bool) (netip.AddrPort, bool) {
	if pl.port != 0 {
		ports = []int{int(pl.port)}
	}
	// A range of IPv4 begins with the network's own address, and ends with the
	// one for all of it.
	whole := pl.at.Addr().Is4() && pl.at.Bits() < 31
	for k := range ports {
		port := uint16(ports[(turn+k)%len(ports)])
		for range tries {
			a := pl.one()
			if whole && (a == pl.at.Addr() || !pl.at.Contains(a.Next())) {
				continue
			}
			if at := netip.AddrPortFrom(a, port); !had[at] {
				return at, true
			}
		}
	}
	return netip.AddrPort{}, false
}

// Endpoints returns up to n of p, in the order they are to be tried in: one of
// each of its addresses and ranges in turn, on one of its ports in turn, so that
// the first few are of as many places and ports as there are. Those of IPv6 only
// with six, which says that the device reaches the internet over it.
func (p Places) Endpoints(n int, six bool) []netip.AddrPort {
	var from []place
	for _, s := range p.Addresses {
		if pl, err := parse(s); err == nil && (six || pl.at.Addr().Is4()) {
			from = append(from, pl)
		}
	}
	var out []netip.AddrPort
	had := map[netip.AddrPort]bool{}
	for len(from) > 0 && len(out) < n {
		from = slices.DeleteFunc(from, func(pl place) bool {
			if len(out) >= n {
				return false
			}
			at, ok := pl.next(p.Ports, len(out), had)
			if ok {
				had[at] = true
				out = append(out, at)
			}
			return !ok
		})
	}
	return out
}

// Has reports whether at is one of p: an address of it, or of one of its ranges,
// on its own port or on one of p's.
func (p Places) Has(at netip.AddrPort) bool {
	return slices.ContainsFunc(p.Addresses, func(s string) bool {
		pl, err := parse(s)
		return err == nil && pl.at.Contains(at.Addr().Unmap()) && (pl.port == at.Port() || pl.port == 0 && slices.Contains(p.Ports, int(at.Port())))
	})
}

// Forms are the forms for the first message to the registration API to go in, straight over
// the network, besides whole and in pieces (hellos.Forms): for a network that stops connections
// by the names they show. Who knows the network gives them, which is the engine.
type Forms struct {
	// First is the form that got through last there, whole or in pieces too, and FirstAt where
	// to, if the API was reached there; each "" where that is not known.
	First, FirstAt string
	// List is in the order they are to be tried in.
	List []Form
	// Went, if set, is told in which form the API was reached, and answered, and where.
	Went func(form, addr string)
}

// Form is one.
type Form struct {
	Name string
	// Dial makes TLS to addr, a host and its port, for name, as the API takes it.
	Dial func(ctx context.Context, name, addr string) (net.Conn, error)
	// Stopped, if set, is told of a connection it made that nothing more came on.
	Stopped func(net.Conn)
}

// Route is where the registration API is asked: Name, at Addr if that is one, and
// else where the name leads.
type Route struct {
	Name string
	Addr netip.Addr
}

// ParseRoute reads one of Lists.API.
func ParseRoute(s string) (Route, error) {
	name, at, has := strings.Cut(s, "@")
	if err := hellos.CheckName(name); err != nil {
		return Route{}, err
	}
	r := Route{Name: name}
	if has {
		a, err := netip.ParseAddr(at)
		if err != nil {
			return Route{}, fmt.Errorf("%q: after the @ goes an IP address", s)
		}
		r.Addr = a
	}
	return r, nil
}

//go:embed initial.json
var initial []byte

// Initial is what comes with Novra.
var Initial = sync.OnceValue(func() Lists {
	var l Lists
	err := json.Unmarshal(initial, &l)
	if err == nil {
		err = l.Validate()
	}
	if err != nil {
		panic("places: initial.json: " + err.Error())
	}
	return l
})

// Source is where a list comes from.
type Source string

const (
	User    Source = "user"
	Builtin Source = "initial"
)

// Now is what holds, and where each list comes from, by its name: "names",
// "http3.addresses", "http3.ports", the same of "http2" and "wireguard", "api",
// "resolvers" and "fill".
type Now struct {
	Lists
	From map[string]Source `json:"from"`
}

// On is what holds with what the user set: each list is theirs where they set
// one, whole, else the one that comes with Novra.
func On(user Lists) Now {
	now := Now{Lists: Initial(), From: map[string]Source{}}
	take(now.From, "names", &now.Names, user.Names)
	for _, t := range []struct {
		kind Kind
		to   *Places
	}{{HTTP3, &now.HTTP3}, {HTTP2, &now.HTTP2}, {WireGuard, &now.WireGuard}} {
		take(now.From, string(t.kind)+".addresses", &t.to.Addresses, user.Of(t.kind).Addresses)
		take(now.From, string(t.kind)+".ports", &t.to.Ports, user.Of(t.kind).Ports)
	}
	take(now.From, "api", &now.API, user.API)
	take(now.From, "resolvers", &now.Resolvers, user.Resolvers)
	now.From["fill"] = Builtin
	if user.Fill != "" {
		now.Fill, now.From["fill"] = user.Fill, User
	}
	return now
}

func take[T any](from map[string]Source, name string, to *[]T, user []T) {
	from[name] = Builtin
	if len(user) > 0 {
		*to, from[name] = user, User
	}
}
