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
	clients []carrier.Client
	undo    []func()
	once    sync.Once
}

// close takes the device away and puts back what opening it changed.
func (t *tunnelDevice) close() {
	t.once.Do(func() {
		if t.ingress != nil {
			t.ingress.Close()
		}
		for _, c := range t.clients {
			c.Close()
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
	t := &tunnelDevice{}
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

	// The resolvers: through the tunnel for most names, the network's
	// own for the names the rules send directly.
	cfg := tundns.Config{Logger: e.log.With("component", "dns")}
	for _, text := range settings.DNS {
		endpoint, err := carrier.ParseResolver(text)
		if err != nil {
			t.close()
			return nil, config.InvalidSettings("tun.dns: %v", err)
		}
		client := carrier.NewClient(endpoint, carrier.Options{
			Fingerprint: carrier.FingerprintGo,
			Dial: func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
				return e.out.DialStream(ctx, transport.AddressFromAddrPort(addr))
			},
		})
		t.clients = append(t.clients, client)
		cfg.Tunnel = append(cfg.Tunnel, client)
	}
	if s.router != nil {
		resolvers := hostdns.Upstreams
		if e.cfg.Resolvers != nil {
			resolvers = e.cfg.Resolvers
		}
		for _, server := range resolvers() {
			if addr, err := netip.ParseAddrPort(server); err == nil {
				client := carrier.NewClient(carrier.Endpoint{Scheme: carrier.SchemeUDP, Addr: addr}, carrier.Options{})
				t.clients = append(t.clients, client)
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

	dev, err := e.cfg.OpenTUN(TUNOptions{Name: settings.Name, MTU: settings.MTU, Mark: e.cfg.Mark, Logger: log})
	if err != nil {
		t.close()
		return nil, fmt.Errorf("the tunnel device cannot be opened: %w", err)
	}
	t.name = dev.Name()
	dial := tunDialer{&routed{router: s.router, tunnel: e.out, log: e.log.With("component", "router"), c: &e.routes}}
	in, err := ingress.Start(dev, dial, tundns.New(cfg), log)
	if err != nil {
		dev.Close()
		t.close()
		return nil, fmt.Errorf("the tunnel device cannot be used: %w", err)
	}
	t.ingress = in
	return t, nil
}
