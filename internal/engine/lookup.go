// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/geo"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundns"
)

// resolverDial is how long a connection to a resolver may take to be made through the
// tunnel: that is two round trips, which take seconds each on a slow line that carries
// something else, and none of the names asked for meanwhile waits longer than it may.
const resolverDial = 20 * time.Second

// tunnelResolvers makes clients of the resolvers the settings name for
// names asked through the tunnel (tun.dns), reached through it.
//
// While the way in use rides on DNS, the resolvers the settings come with
// are asked at their addresses over plain DNS on TCP, not over HTTPS: a
// TLS handshake costs a way over DNS some twenty queries (a hello with a
// post-quantum key share is about 1.5 KB), and the first name after
// connecting waited for it. Only from the server to the resolver does a
// name go in the clear; in the tunnel it is as hidden as the rest.
// Resolvers the user chose are asked as chosen.
func (e *Engine) tunnelResolvers(settings config.Settings) ([]carrier.Client, error) {
	opts := carrier.Options{
		Fingerprint: carrier.FingerprintGo,
		DialWithin:  resolverDial,
		Dial: func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			return e.out.dialStream(ctx, transport.AddressFromAddrPort(addr))
		},
		// A resolver asked over UDP is asked over the way's datagrams;
		// over TCP where the way carries none.
		DialPacket: func(ctx context.Context, addr netip.AddrPort) (net.PacketConn, error) {
			conn, err := e.out.DialPacket(ctx, transport.AddressFromAddrPort(addr))
			if transport.CodeOf(err) == transport.DialCommandNotSupported {
				return nil, fmt.Errorf("%w: %w", errors.ErrUnsupported, err)
			}
			return conn, err
		},
	}
	usual := slices.Equal(settings.TUN.DNS, config.DefaultSettings().TUN.DNS)
	var clients []carrier.Client
	for _, text := range settings.TUN.DNS {
		endpoint, err := carrier.ParseResolver(text)
		if err != nil {
			for _, c := range clients {
				c.Close()
			}
			return nil, config.InvalidSettings("tun.dns: %v", err)
		}
		client := carrier.NewClient(endpoint, opts)
		if usual && endpoint.Scheme == carrier.SchemeHTTPS {
			plain := carrier.Endpoint{Scheme: carrier.SchemeTCP, Addr: netip.AddrPortFrom(endpoint.Addr.Addr(), 53)}
			client = &overDNSClient{usual: client, plain: carrier.NewClient(plain, opts), overDNS: e.out.overDNS}
		}
		clients = append(clients, askingClient{client, e.out})
	}
	return clients, nil
}

// networkEvery is how long the network's own resolvers are taken to be what they were.
const networkEvery = time.Second

// networkResolvers are the resolvers of the network the device is on, for the names the rules
// send directly. A device goes from one network to another while the tunnel stays up, as a
// phone does from Wi-Fi to its mobile network, and the resolvers of the one do not answer on
// the other: so the system is asked which they are as a name is asked for, once every
// networkEvery at the most.
type networkResolvers struct {
	list func() []string // the system's word, as host:port
	log  *slog.Logger

	mu      sync.Mutex
	closed  bool
	asked   time.Time // the system was, by the clock on the wall: a phone sleeps, and wakes elsewhere
	servers []netip.AddrPort
	clients []carrier.Client // of servers
}

// now returns those of the network the device is on now.
func (n *networkResolvers) now() []tundns.Exchanger {
	n.mu.Lock()
	defer n.mu.Unlock()
	if now := time.Now().Round(0); !n.closed && now.Sub(n.asked).Abs() >= networkEvery {
		n.asked = now
		n.take(n.list())
	}
	var out []tundns.Exchanger
	for _, c := range n.clients {
		out = append(out, c)
	}
	return out
}

// take has the resolvers be those of list from now on, where they are others. Called with n.mu
// held.
func (n *networkResolvers) take(list []string) {
	var servers []netip.AddrPort
	for _, server := range list {
		if addr, err := netip.ParseAddrPort(server); err == nil {
			servers = append(servers, addr)
		}
	}
	if slices.Equal(servers, n.servers) {
		return
	}
	if len(n.servers) > 0 {
		n.log.Debug("the network's own resolvers are others now", "were", fmt.Sprint(n.servers), "are", fmt.Sprint(servers))
	}
	n.drop()
	n.servers = servers
	for _, addr := range servers {
		n.clients = append(n.clients, carrier.NewClient(carrier.Endpoint{Scheme: carrier.SchemeUDP, Addr: addr}, carrier.Options{Resend: true}))
	}
}

// drop closes the clients there are. Called with n.mu held.
func (n *networkResolvers) drop() {
	for _, c := range n.clients {
		c.Close()
	}
	n.servers, n.clients = nil, nil
}

func (n *networkResolvers) close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.closed = true
	n.drop()
}

// overDNSClient asks plain while the way in use rides on DNS, and usual
// otherwise (tunnelResolvers).
type overDNSClient struct {
	usual, plain carrier.Client
	overDNS      func() bool
}

func (c *overDNSClient) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	if c.overDNS() {
		return c.plain.Exchange(ctx, query)
	}
	return c.usual.Exchange(ctx, query)
}

// Prepare is carrier.Prepare's: over DNS nothing is made before it is asked for.
func (c *overDNSClient) Prepare() {
	if !c.overDNS() {
		carrier.Prepare(c.usual)
	}
}

func (c *overDNSClient) Close() error {
	return errors.Join(c.usual.Close(), c.plain.Close())
}

// carrierClient is what lookups ask a resolver through.
type carrierClient interface {
	Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error)
}

// How long what a lookup found is kept: as its records say, within these
// bounds; and how many names are kept.
const (
	lookupMinKeep = 30 * time.Second
	lookupMaxKeep = 5 * time.Minute
	lookupKept    = 1024
)

// lookups looks names up for the routing rules' domain strategy, through
// the tunnel, and keeps what it found for a while.
type lookups struct {
	clients []carrierClient

	mu   sync.Mutex
	kept map[string]lookedUp
}

type lookedUp struct {
	addrs []netip.Addr
	until time.Time
}

// resolve implements router.Resolver.
func (l *lookups) resolve(ctx context.Context, name string) ([]netip.Addr, error) {
	now := time.Now()
	l.mu.Lock()
	if got, ok := l.kept[name]; ok && now.Before(got.until) {
		l.mu.Unlock()
		return got.addrs, nil
	}
	l.mu.Unlock()

	type answer struct {
		addrs []netip.Addr
		ttl   uint32
		err   error
	}
	answers := make(chan answer, 2)
	for _, typ := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		go func() {
			addrs, ttl, err := l.ask(ctx, name, typ)
			answers <- answer{addrs, ttl, err}
		}()
	}
	var addrs []netip.Addr
	var errs []error
	ttl := uint32(lookupMaxKeep / time.Second)
	for range 2 {
		a := <-answers
		if a.err != nil {
			errs = append(errs, a.err)
			continue
		}
		addrs = append(addrs, a.addrs...)
		if len(a.addrs) > 0 {
			ttl = min(ttl, a.ttl)
		}
	}
	if len(errs) == 2 {
		return nil, errors.Join(errs...)
	}
	keep := min(max(time.Duration(ttl)*time.Second, lookupMinKeep), lookupMaxKeep)
	l.mu.Lock()
	if l.kept == nil || len(l.kept) >= lookupKept {
		l.kept = map[string]lookedUp{}
	}
	l.kept[name] = lookedUp{addrs: addrs, until: now.Add(keep)}
	l.mu.Unlock()
	return addrs, nil
}

// ask asks the resolvers in order for the records of one type.
func (l *lookups) ask(ctx context.Context, name string, typ dnsmessage.Type) ([]netip.Addr, uint32, error) {
	fqdn, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return nil, 0, err
	}
	var id [2]byte
	rand.Read(id[:])
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: binary.BigEndian.Uint16(id[:]), RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: fqdn, Type: typ, Class: dnsmessage.ClassINET}},
	}
	query, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}
	if len(l.clients) == 0 {
		return nil, 0, errors.New("no resolver to ask through the tunnel (tun.dns)")
	}
	var errs []error
	for _, c := range l.clients {
		response, _, err := c.Exchange(ctx, query)
		if err == nil {
			return addrsOf(response, typ)
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, 0, errors.Join(errs...)
}

// addrsOf reads the addresses of a response, and the least time its
// records may be kept.
func addrsOf(response []byte, typ dnsmessage.Type) ([]netip.Addr, uint32, error) {
	var p dnsmessage.Parser
	header, err := p.Start(response)
	if err != nil {
		return nil, 0, err
	}
	if header.RCode != dnsmessage.RCodeSuccess && header.RCode != dnsmessage.RCodeNameError {
		return nil, 0, errors.New("the resolver answered " + header.RCode.String())
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}
	var addrs []netip.Addr
	ttl := uint32(lookupMaxKeep / time.Second)
	for {
		h, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			return addrs, ttl, nil
		}
		if err != nil {
			return nil, 0, err
		}
		switch {
		case h.Type == typ && typ == dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return nil, 0, err
			}
			addrs = append(addrs, netip.AddrFrom4(r.A))
			ttl = min(ttl, h.TTL)
		case h.Type == typ && typ == dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return nil, 0, err
			}
			addrs = append(addrs, netip.AddrFrom16(r.AAAA))
			ttl = min(ttl, h.TTL)
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, err
			}
		}
	}
}

// routerFor returns the session's router, with a way to look names up
// through the tunnel where its domain strategy asks for one. The clients
// it makes for that are closed when the session ends.
func (e *Engine) routerFor(s *session) *router.Router {
	if !s.router.Looks() {
		return s.router
	}
	clients, err := e.tunnelResolvers(s.settings)
	if err != nil {
		// The settings were checked before connecting.
		e.log.Warn("names cannot be looked up for the routing rules", "err", err)
		return s.router
	}
	s.work.Add(1)
	go func() {
		defer s.work.Done()
		<-s.ctx.Done()
		for _, c := range clients {
			c.Close()
		}
	}()
	l := &lookups{}
	for _, c := range clients {
		l.clients = append(l.clients, c)
	}
	return s.router.WithResolver(l.resolve)
}

// geoFiles are where the routing rules' lists are read from.
func (e *Engine) geoFiles() geo.Files { return geo.Files{Dir: e.cfg.GeoDir} }
