// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
)

// A DNS way in answers on port 53 of the server itself. Links say where that is, for
// clients to ask it there without a resolver between (Inbound.Direct), beside the resolvers.

// asksItself reports whether links have clients ask the server itself on its DNS way in.
func (f *File) asksItself(in Inbound) bool {
	if in.Direct != nil {
		return *in.Direct
	}
	return slices.ContainsFunc(f.Inbounds, func(o Inbound) bool {
		return !o.Disabled && o.Type != InboundDNS && o.Type != InboundTURN && !o.viaCDN()
	})
}

// itselfAt is where the server is asked itself on its DNS way in: the address of its own the
// way listens on, or the one the file says, or one another way is reached at, or the
// machine's; the zero where none is known.
func (f *File) itselfAt(in Inbound) netip.Addr {
	if host, _, err := net.SplitHostPort(in.listen()); err == nil {
		if a, err := netip.ParseAddr(host); err == nil && isPublic(a) {
			return a.Unmap()
		}
	}
	said := []string{strings.Trim(f.Address, "[]")}
	if f.Address == "" {
		for _, o := range f.Inbounds {
			if o.Disabled || o.Type == InboundDNS || o.Type == InboundTURN || o.viaCDN() {
				continue
			}
			if at, err := o.address(); err == nil {
				said = append(said, at.Host())
			}
		}
	}
	for _, s := range said {
		if a, err := netip.ParseAddr(s); err == nil && !a.IsLoopback() && !a.IsUnspecified() {
			return a.Unmap()
		}
	}
	return f.self
}

// isPublic reports whether a is an address the world may reach a machine at.
func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !sharedAddresses.Contains(a)
}

// sharedAddresses are those of an operator's own network, behind which its subscribers are
// (RFC 6598).
var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// itselfKey is how the DNS way in of links says where the server is asked itself, and under
// which names, if the file has some; "" where they do not say it.
func (f *File) itselfKey(in Inbound) string {
	at := f.itselfAt(in)
	if !f.asksItself(in) || !at.IsValid() {
		return ""
	}
	return carrier.ItselfKey(netip.AddrPortFrom(at, carrier.ItselfPort), f.CDN.DNS)
}

// itselfZones gives the DNS way in the names it is asked itself under, as they are now: those
// the file has, and those that come with Novra, which links without the file's have; none
// while links do not say where the server is.
func (s *Server) itselfZones(in Inbound) func() []dnswire.Zone {
	zone, _ := dnswire.ParseZone(in.Zone)
	key := wayKey(in)
	var mu sync.Mutex
	var of *File
	var zones []dnswire.Zone
	return func() []dnswire.Zone {
		f := s.File()
		mu.Lock()
		defer mu.Unlock()
		if f != of {
			of, zones = f, nil
			if slices.ContainsFunc(f.Inbounds, func(now Inbound) bool { return wayKey(now) == key && f.asksItself(now) }) {
				zones = dnswire.OtherZones(slices.Concat(f.CDN.DNS, hellos.DNSNames()), zone)
			}
		}
		return zones
	}
}

// located is f knowing the machine's own address, where it needs that and does not say it.
func (s *Server) located(f *File) *File {
	for _, in := range f.Inbounds {
		if in.Type == InboundDNS && !in.Disabled && f.asksItself(in) && !f.itselfAt(in).IsValid() {
			with := *f
			with.self = s.machine.address(f.Host())
			return &with
		}
	}
	return f
}

// machineAddress is the machine's own public address: the one it reaches the world from, or
// another of its interfaces', or else, behind a network's own router, what the name points to
// that its file says it is reached at.
type machineAddress struct {
	mu   sync.Mutex
	name string
	addr netip.Addr
	at   time.Time
	busy bool
	// interfaces and lookup are the system's, but in tests.
	interfaces func() []string
	lookup     func(ctx context.Context, name string) ([]netip.Addr, error)
}

// lookedUpEvery is how often the name is looked up again.
const lookedUpEvery = time.Hour

// address returns it, or the zero while it is not known: a name is looked up beside, for who
// asks next.
func (o *machineAddress) address(name string) netip.Addr {
	interfaces, lookup := o.interfaces, o.lookup
	if interfaces == nil {
		interfaces = func() []string { return append([]string{ownAddress()}, machineAddresses()...) }
	}
	if lookup == nil {
		lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
		}
	}
	for _, s := range interfaces() {
		if a, err := netip.ParseAddr(s); err == nil && isPublic(a) {
			return a.Unmap()
		}
	}
	if name == "" {
		return netip.Addr{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.name != name {
		o.name, o.addr, o.at = name, netip.Addr{}, time.Time{}
	}
	if !o.busy && time.Since(o.at) >= lookedUpEvery {
		o.busy = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			found, _ := lookup(ctx, name)
			// IPv4 first: more networks have it.
			slices.SortStableFunc(found, func(a, b netip.Addr) int { return a.Unmap().BitLen() - b.Unmap().BitLen() })
			o.mu.Lock()
			defer o.mu.Unlock()
			o.busy, o.at = false, time.Now()
			if o.name != name {
				o.at = time.Time{}
				return
			}
			for _, a := range found {
				if isPublic(a) {
					o.addr = a.Unmap()
					return
				}
			}
			if !o.addr.IsValid() {
				o.at = time.Now().Add(time.Minute - lookedUpEvery) // again in a minute
			}
		}()
	}
	return o.addr
}
