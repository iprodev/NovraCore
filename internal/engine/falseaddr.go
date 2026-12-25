// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/iprodev/novracore/internal/ingress"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

// Networks that hide sites answer for their names with an address on the
// local network, the same for all of them, and applications keep it from
// before the tunnel was up. A connection to it with the name it is for is
// sent through the tunnel by that name, once the name was looked up through
// the tunnel and found to be elsewhere. What was found is kept by network:
// a new connection need not find it again, nor while names are not answered
// yet. An address found false for two sites is false for every name on the
// network: no name is looked up for it any more, and datagrams to it are
// refused at once, so that what tries QUIC first goes on to TCP, which says
// its name. That much is kept between runs, the addresses alone: which
// sites were asked for is not.
const (
	// trueKept is how long a name whose own address is on the local
	// network is known as such, falseKept, how long one that is not, or an
	// address false for every name.
	trueKept    = 10 * time.Minute
	falseKept   = 24 * time.Hour
	falseLookup = 3 * time.Second
	// How many networks, and of each how many names and addresses, are
	// kept.
	falseNetworks = 16
	falseNames    = 1024
	falseAddrs    = 32
	// falseName is what the addresses are kept under between runs.
	falseName = "false_addresses"
)

// errFalseAddress is what datagrams to a false address get.
var errFalseAddress = &transport.DialError{Code: transport.DialConnectionRefused, Err: errors.New("the address is false: the network gives it for the sites it hides")}

// falsehoods is what was found of the addresses on the local network that
// applications were given, by network.
type falsehoods struct {
	mu   sync.Mutex
	nets map[string]*falseNet
}

type falseNet struct {
	names map[string]falseVerdict
	addrs map[netip.Addr]*falseAddr
}

// falseVerdict is what was found of a name given an address: whether that
// address is false, and until when that is kept.
type falseVerdict struct {
	false bool
	until time.Time
}

// falseAddr is what was found of an address: the sites it is false for,
// each with the addresses it has on the internet; and since when it is
// known to be false for every name, zero while it is not.
type falseAddr struct {
	sites map[string][]netip.Addr
	since time.Time
}

// of is what was found on network. Under f.mu.
func (f *falsehoods) of(network string) *falseNet {
	n := f.nets[network]
	if n == nil {
		if f.nets == nil || len(f.nets) >= falseNetworks {
			f.nets = map[string]*falseNet{}
		}
		n = &falseNet{names: map[string]falseVerdict{}, addrs: map[netip.Addr]*falseAddr{}}
		f.nets[network] = n
	}
	return n
}

// always reports whether addr is false for every name on network.
func (f *falsehoods) always(network string, addr netip.Addr, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.nets[network]
	if n == nil {
		return false
	}
	a := n.addrs[addr]
	return a != nil && !a.since.IsZero() && now.Sub(a.since) < falseKept
}

// known returns what was found of name given addr on network, ok false
// where that is not known, or was too long ago.
func (f *falsehoods) known(network, name string, addr netip.Addr, now time.Time) (isFalse, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.nets[network]
	if n == nil {
		return false, false
	}
	v, ok := n.names[name+" "+addr.String()]
	return v.false, ok && now.Before(v.until)
}

// found notes that name, given addr on network, is at the addresses at on
// the internet. It returns whether addr is false for it, and whether it is
// known to be false for every name by this: it is false for two sites that
// share no address. (Two names of one server in the house, which the
// network inside answers for with its address there, share theirs outside.)
func (f *falsehoods) found(network, name string, addr netip.Addr, at []netip.Addr, now time.Time) (isFalse, always bool) {
	isFalse = !slices.ContainsFunc(at, func(a netip.Addr) bool { return a.Unmap().IsPrivate() })
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.of(network)
	if len(n.names) >= falseNames {
		clear(n.names)
	}
	v := falseVerdict{false: isFalse, until: now.Add(trueKept)}
	if isFalse {
		v.until = now.Add(falseKept)
	}
	n.names[name+" "+addr.String()] = v
	a := n.addrs[addr]
	if !isFalse {
		if a != nil {
			// Something is there after all.
			delete(n.addrs, addr)
		}
		return false, false
	}
	if a == nil {
		if len(n.addrs) >= falseAddrs {
			clear(n.addrs)
		}
		a = &falseAddr{}
		n.addrs[addr] = a
	}
	site, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		site = name
	}
	if a.sites == nil {
		a.sites = map[string][]netip.Addr{}
	}
	for other, theirs := range a.sites {
		if other != site && !slices.ContainsFunc(theirs, func(x netip.Addr) bool { return slices.Contains(at, x) }) {
			always = a.since.IsZero() || now.Sub(a.since) >= falseKept
			a.since = now
			break
		}
	}
	if len(a.sites) < 8 {
		a.sites[site] = slices.Clone(at)
	}
	return true, always
}

// kept is the addresses false for every name, by network, to be kept
// between runs; and keep takes them back.
func (f *falsehoods) kept() map[string]map[string]time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]map[string]time.Time{}
	for network, n := range f.nets {
		for addr, a := range n.addrs {
			if a.since.IsZero() {
				continue
			}
			if out[network] == nil {
				out[network] = map[string]time.Time{}
			}
			out[network][addr.String()] = a.since.UTC().Truncate(time.Second)
		}
	}
	return out
}

func (f *falsehoods) keep(kept map[string]map[string]time.Time, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for network, addrs := range kept {
		for text, since := range addrs {
			if addr, err := netip.ParseAddr(text); err == nil && now.Sub(since) < falseKept {
				f.of(network).addrs[addr] = &falseAddr{since: since}
			}
		}
	}
}

// recallFalse reads what the last run kept of false addresses.
func (e *Engine) recallFalse() {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	var kept map[string]map[string]time.Time
	if raw := m.Kept(falseName); len(raw) > 0 && json.Unmarshal(raw, &kept) == nil {
		e.falses.keep(kept, time.Now())
	}
}

// keepFalse writes the false addresses to the memory.
func (e *Engine) keepFalse() {
	m, ok := e.cfg.Memory.(KeptMemory)
	if !ok {
		return
	}
	raw, err := json.Marshal(e.falses.kept())
	if err == nil {
		err = m.Keep(falseName, raw)
	}
	if err != nil {
		e.log.Debug("the false addresses of the network could not be kept", "err", err)
	}
}

// localServices are the ports of what is asked of the local network itself,
// its router above all, over UDP: DHCP, NetBIOS, SSDP, the asking for a port
// (NAT-PMP, PCP) and mDNS. A network may give its router's own address for
// the names it hides.
var localServices = []uint16{67, 68, 137, 138, 1900, 5350, 5351, 5353}

// benchmarks are the blocks set aside for measuring networks (RFC 2544, RFC
// 5180): nothing on the internet is there. Some VPNs answer for every name with
// an address of theirs in them, to tell by it later which site a connection is
// for, and applications keep those after that VPN is gone.
var benchmarks = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("2001:2::/48")}

// errMadeUp is what a destination known by such an address alone gets, at once:
// the application is to ask for the name again.
var errMadeUp = &transport.DialError{Code: transport.DialConnectionRefused, Err: errors.New("the address is no one's: another VPN gave it in place of a site's")}

// madeUp reports whether dst is an address in benchmarks, but for those of the
// tunnel's own device.
func madeUp(dst transport.Address) bool {
	ip, ok := dst.IP()
	if !ok {
		return false
	}
	ip = ip.Unmap()
	in := func(p netip.Prefix) bool { return p.Contains(ip) }
	return slices.ContainsFunc(benchmarks, in) && !slices.ContainsFunc(ingress.Own, in)
}

// byName is q with the name the application was seen to want in the place of the
// address it has, ok false where it was seen to want none.
func byName(q router.Query) (named router.Query, ok bool) {
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") {
		return q, false
	}
	dst, err := transport.ParseAddress(net.JoinHostPort(name, strconv.Itoa(int(q.Dst.Port()))))
	if err != nil {
		return q, false
	}
	return router.Query{Network: q.Network, Dst: dst, Protocol: q.Protocol}, true
}

// sendsDirectly reports whether a rule of the user's sends q directly: to a
// network of theirs, whatever its addresses.
func (r *routed) sendsDirectly(ctx context.Context, q router.Query) bool {
	d := r.router.Decide(ctx, q)
	return d.Action == router.Direct && d.Why != "default"
}

// falsePacket reports whether datagrams to dst go nowhere: it is an address
// false for every name here, or one made up.
func (r *routed) falsePacket(dst transport.Address) bool {
	if madeUp(dst) {
		return !r.sendsDirectly(context.Background(), router.Query{Network: "udp", Dst: dst})
	}
	ip, ok := dst.IP()
	if r.falses == nil || !ok || !ip.Unmap().IsPrivate() || slices.Contains(localServices, dst.Port()) {
		return false
	}
	return r.falses.always(r.network(), ip.Unmap(), time.Now())
}

// falseAddress returns the name to reach instead of q's destination, where
// that is an address of the local network an application was given for a
// name the internet knows elsewhere. The rules reach the local network
// directly; the site, by its name, they send through the tunnel. The name
// is looked up through the tunnel first: a name whose own address is on the
// local network (a router's, a media server's) stays where it is; but for
// an address known to be false for every name, which needs no looking up.
// "" for any other destination.
func (r *routed) falseAddress(ctx context.Context, q router.Query) string {
	if q.Name == "" || r.lookup == nil || r.falses == nil {
		return ""
	}
	ip, ok := q.Dst.IP()
	if ip = ip.Unmap(); !ok || !ip.IsPrivate() {
		return ""
	}
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") {
		return ""
	}
	if _, icann := publicsuffix.PublicSuffix(name); !icann {
		return ""
	}
	byName, err := transport.ParseAddress(net.JoinHostPort(name, strconv.Itoa(int(q.Dst.Port()))))
	if err != nil {
		return ""
	}
	if d := r.router.Decide(ctx, router.Query{Network: q.Network, Dst: byName, Protocol: q.Protocol}); d.Action != router.Tunnel || d.Outbound != "" {
		return ""
	}
	network, now := r.network(), time.Now()
	if r.falses.always(network, ip, now) {
		return name
	}
	isFalse, ok := r.falses.known(network, name, ip, now)
	if !ok {
		lctx, cancel := context.WithTimeout(ctx, falseLookup)
		addrs, err := r.lookup(lctx, name)
		cancel()
		if err != nil || len(addrs) == 0 {
			// Not known: as the application asks.
			return ""
		}
		var always bool
		isFalse, always = r.falses.found(network, name, ip, addrs, now)
		if isFalse {
			r.log.Info("an application was given an address on the local network for a site the internet knows elsewhere, as some networks answer for sites they hide: it goes through the tunnel by its name",
				"name", name, "address", ip.String())
		}
		if always {
			r.log.Info("an address on the local network was given for two sites the internet knows elsewhere: it is taken for false for every name on this network", "address", ip.String())
			if r.keepFalse != nil {
				r.keepFalse()
			}
		}
	}
	if !isFalse {
		return ""
	}
	return name
}

// networkSeen is the network the device was last seen on.
type networkSeen struct {
	mu   sync.Mutex
	name string
	at   time.Time
}

// networkFor is how long the network seen stands: asking the system for it
// for every connection would cost.
const networkFor = 5 * time.Second

// networkNow is the network the device is on, as it was seen within
// networkFor.
func (e *Engine) networkNow() string {
	if e.cfg.Network == nil {
		return ""
	}
	n := &e.onNetwork
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.at.IsZero() || time.Since(n.at) >= networkFor {
		n.name, n.at = e.cfg.Network(), time.Now()
	}
	return n.name
}
