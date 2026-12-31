// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/ingress"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/tundns"
)

// A TUNDevice is a tunnel device as the engine uses one.
type TUNDevice interface {
	ingress.Device
	// Name returns the device's name.
	Name() string
}

// TUNOptions say what device to open.
type TUNOptions struct {
	// Name and MTU are those of the settings; empty and zero mean the
	// usual.
	Name string
	MTU  int
	// Mark is the mark the engine's own sockets carry, which the
	// routing into the device has to leave alone.
	Mark   uint32
	Logger *slog.Logger
}

// ErrNoTUN is returned by Connect when the settings ask for a tunnel
// device and the engine was given no way to open one.
var ErrNoTUN = errors.New("engine: a tunnel device cannot be opened here")

// tunnelDevice is a session's tunnel device with what belongs to it.
type tunnelDevice struct {
	name    string
	ingress *ingress.Ingress
	// opened are the settings the device was opened with: another
	// session takes it over only if it asks for the same device.
	opened config.TUNSettings
	// route is how what comes in is carried: a session's rules and
	// resolvers, put in place of the last one's when a session takes
	// the device over.
	route atomic.Pointer[tunRoute]
	undo  []func()
	once  sync.Once
}

// tunRoute is how a session carries what comes into the device.
type tunRoute struct {
	dial    tunDialer
	dns     *tundns.Resolver
	clients []carrier.Client
}

func (r *tunRoute) close() {
	for _, c := range r.clients {
		c.Close()
	}
}

// connected has the resolver that names are asked of first be connected to now: a chain is
// up, or another took its place, and every application asks for its names at once.
func (t *tunnelDevice) connected() {
	if t == nil {
		return
	}
	if r := t.route.Load(); r != nil && len(r.clients) > 0 {
		carrier.Prepare(r.clients[0])
	}
}

// deviceRoute is what the device's ingress dials and resolves with: the
// route in place.
type deviceRoute struct{ t *tunnelDevice }

func (d deviceRoute) Sniffs() bool { return d.t.route.Load().dial.Sniffs() }

func (d deviceRoute) Names() bool { return d.t.route.Load().dial.Names() }

func (d deviceRoute) NameOnly(dst transport.Address) bool {
	return d.t.route.Load().dial.NameOnly(dst)
}

func (d deviceRoute) DialStream(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.Conn, error) {
	return d.t.route.Load().dial.DialStream(ctx, dst, seen)
}

func (d deviceRoute) RefusesPacket(dst transport.Address) bool {
	return d.t.route.Load().dial.RefusesPacket(dst)
}

func (d deviceRoute) DialPacket(ctx context.Context, dst transport.Address, seen ingress.Seen) (net.PacketConn, error) {
	return d.t.route.Load().dial.DialPacket(ctx, dst, seen)
}

func (d deviceRoute) Exchange(ctx context.Context, query []byte, udp bool) []byte {
	return d.t.route.Load().dns.Exchange(ctx, query, udp)
}

// reroute puts a session's route in place of the last one's.
func (t *tunnelDevice) reroute(r *tunRoute) {
	if old := t.route.Swap(r); old != nil {
		old.close()
	}
}

// fits reports whether a session asking for settings can take the device
// over as it is.
func (t *tunnelDevice) fits(settings config.TUNSettings) bool {
	return settings.Enabled && !settings.CloseOnSwitch && settings.Name == t.opened.Name && settings.MTU == t.opened.MTU
}

// close takes the device away and puts back what opening it changed.
func (t *tunnelDevice) close() {
	t.once.Do(func() {
		if t.ingress != nil {
			t.ingress.Close()
		}
		if r := t.route.Load(); r != nil {
			r.close()
		}
		for i := len(t.undo) - 1; i >= 0; i-- {
			t.undo[i]()
		}
	})
}

// openTUN opens the session's tunnel device and starts carrying what
// applications send into it. Like the proxy it is there before the chain
// is: until a chain is up, what the rules send through the tunnel is
// refused, and nothing leaves the device for the network under it.
func (e *Engine) openTUN(s *session) (*tunnelDevice, error) {
	if e.cfg.OpenTUN == nil {
		return nil, ErrNoTUN
	}
	settings := s.settings.TUN
	t := &tunnelDevice{opened: settings}
	log := e.log.With("component", "tun")

	// From here on the engine's own sockets carry the mark, and its own
	// lookups go to the network's resolvers: both must be so before the
	// system starts sending everything into the device, the engine's own
	// traffic included if nothing told it apart.
	if e.cfg.Mark != 0 {
		sockmark.Set(e.cfg.Mark)
		restore := hostdns.Use(hostdns.Upstreams())
		t.undo = append(t.undo, func() {
			restore()
			sockmark.Set(0)
		})
	}
	route, err := e.tunRoute(s)
	if err != nil {
		t.close()
		return nil, err
	}
	t.route.Store(route)
	dev, err := e.cfg.OpenTUN(TUNOptions{Name: settings.Name, MTU: settings.MTU, Mark: e.cfg.Mark, Logger: log})
	if err != nil {
		t.close()
		return nil, fmt.Errorf("the tunnel device cannot be opened: %w", err)
	}
	t.name = dev.Name()
	in, err := ingress.Start(dev, deviceRoute{t}, deviceRoute{t}, log)
	if err != nil {
		dev.Close()
		t.close()
		return nil, fmt.Errorf("the tunnel device cannot be used: %w", err)
	}
	t.ingress = in
	return t, nil
}

// tunRoute makes the session's route for the device: the resolvers,
// through the tunnel for most names and the network's own for the names
// the rules send directly (and the others beside them where those are
// silent), and the rules connections go by.
func (e *Engine) tunRoute(s *session) (*tunRoute, error) {
	r := &tunRoute{}
	cfg := tundns.Config{Logger: e.log.With("component", "dns"), NoIPv6: s.settings.TUN.IPv4Only, Again: func(err error) bool {
		return !e.out.overDNS() && !errors.Is(err, carrier.ErrNoAnswer)
	}}
	clients, err := e.tunnelResolvers(s.settings)
	if err != nil {
		return nil, err
	}
	for _, client := range clients {
		r.clients = append(r.clients, client)
		cfg.Tunnel = append(cfg.Tunnel, client)
	}
	if s.router != nil {
		resolvers := hostdns.Upstreams
		if e.cfg.Resolvers != nil {
			resolvers = e.cfg.Resolvers
		}
		for _, server := range resolvers() {
			if addr, err := netip.ParseAddrPort(server); err == nil {
				client := carrier.NewClient(carrier.Endpoint{Scheme: carrier.SchemeUDP, Addr: addr}, carrier.Options{Resend: true})
				r.clients = append(r.clients, client)
				cfg.Local = append(cfg.Local, client)
			}
		}
		// A name is asked where a connection to it would go.
		cfg.Route = func(name string) tundns.Action {
			dst, err := transport.ParseAddress(net.JoinHostPort(name, "443"))
			if err != nil {
				return tundns.Tunnel
			}
			switch s.router.Route("tcp", dst).Action {
			case router.Direct:
				return tundns.Direct
			case router.Block:
				return tundns.Block
			}
			return tundns.Tunnel
		}
	}
	r.dns = tundns.New(cfg)
	looks := &lookups{}
	for _, c := range cfg.Tunnel {
		looks.clients = append(looks.clients, c)
	}
	r.dial = tunDialer{routed: &routed{router: s.routes, tunnel: e.out, others: s.others, connected: s.held().ID, log: e.log.With("component", "router"), c: &e.routes, lookup: looks.resolve, falses: &e.falses, network: e.networkNow, keepFalse: e.keepFalse, ways: &e.quicWays}, noIPv6: s.settings.TUN.IPv4Only}
	return r, nil
}
