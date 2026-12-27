// SPDX-License-Identifier: AGPL-3.0-or-later

// Package server runs the server side of Novra: its ways in (DNS for a
// tunnel zone, TLS on port 443), the sessions of its users, counted and
// held to what each was given, and what is done with each stream (relayed
// or piped). A server is described by a configuration file (File, Open);
// the older way, a Config with a zone and a key, serves DNS alone, to
// clients without user keys.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpsrc"
)

// Modes for streams.
const (
	ModeRelay = "relay" // connect wherever the client asks, within Policy
	ModePipe  = "pipe"  // connect every stream to Upstream
)

// Config configures a server.
type Config struct {
	Zone string
	// Listen is the address for DNS, on both UDP and TCP, normally ":53".
	Listen     string
	PrivateKey []byte
	Mode       string
	Upstream   string
	Policy     Policy
	Logger     *slog.Logger
	// Control, if set, is given each socket opened towards a
	// destination before it connects (relay.Server.Control).
	Control func(network, address string, c syscall.RawConn) error
}

// ErrConfig is wrapped by every configuration error.
var ErrConfig = errors.New("server: invalid configuration")

func (c *Config) zone() (dnswire.Zone, error) { return dnswire.ParseZone(c.Zone) }

// Validate checks the configuration.
func (c *Config) Validate() error {
	if _, err := c.zone(); err != nil {
		return fmt.Errorf("%w: %v", ErrConfig, err)
	}
	if _, err := noise.PublicKey(c.PrivateKey); err != nil {
		return fmt.Errorf("%w: private key: %v", ErrConfig, err)
	}
	switch c.Mode {
	case "", ModeRelay:
		if c.Upstream != "" {
			return fmt.Errorf("%w: upstream is only used in pipe mode", ErrConfig)
		}
	case ModePipe:
		if _, err := transport.ParseAddress(c.Upstream); err != nil {
			return fmt.Errorf("%w: pipe mode needs an upstream host:port: %v", ErrConfig, err)
		}
	default:
		return fmt.Errorf("%w: unknown mode %q", ErrConfig, c.Mode)
	}
	return nil
}

// Run listens on cfg.Listen, on UDP and TCP, and serves until ctx is
// cancelled. It is a program's whole work: on Android, where a static
// program finds no resolvers by itself, it also sees to it that names can
// be looked up.
func Run(ctx context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	hostdns.Install()
	listen := cfg.Listen
	if listen == "" {
		listen = ":53"
	}
	conn, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		conn.Close()
		return err
	}
	return Serve(ctx, cfg, udpsrc.New(conn.(*net.UDPConn)), ln)
}

// Serve serves on an already open DNS socket and, unless ln is nil, on a
// TCP listener as well. It closes both on return.
func Serve(ctx context.Context, cfg Config, conn net.PacketConn, ln net.Listener) error {
	closeAll := func() {
		conn.Close()
		if ln != nil {
			ln.Close()
		}
	}
	if err := cfg.Validate(); err != nil {
		closeAll()
		return err
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	zone, _ := cfg.zone()
	handle := exitHandler(cfg.Mode, cfg.Upstream, cfg.Policy, nil, exitHooks{}, 0, false, log)
	if cfg.Control != nil {
		r := &relay.Server{Policy: cfg.Policy, Control: cfg.Control, NamesOverHTTPS: relay.PublicNamesOverHTTPS, Logger: log.With("component", "relay")}
		if cfg.Mode != ModePipe {
			handle = r.Handle
		}
	}
	log.Info("serving", "zone", zone.String(), "listen", conn.LocalAddr().String(), "mode", modeName(cfg.Mode))
	return serveDNS(ctx, zone, nil, conn, ln, 0, 0, session.ServerConfig{PrivateKey: cfg.PrivateKey, Logger: log.With("component", "session")}, handle, log)
}

// exitHooks are what a relay asks the server of a stream's user
// (relay.Server); each nil for nothing.
type exitHooks struct {
	account func(context.Context) (relay.Account, bool)
	report  func(context.Context, relay.Report) bool
	hints   func(context.Context) relay.Hints
	ways    func(context.Context, []byte) (string, error)
	guard   relay.Guard // nil for none
	keep    func(*net.UDPConn) error
}

// exitHandler returns what is done with each stream.
func exitHandler(mode, upstream string, policy Policy, route relay.Router, hooks exitHooks, idle time.Duration, plainNames bool, log *slog.Logger) func(context.Context, net.Conn) {
	if mode == ModePipe {
		p := &relay.Pipe{Upstream: upstream, Logger: log.With("component", "pipe")}
		return p.Handle
	}
	r := &relay.Server{Policy: policy, Route: route, Account: hooks.account, Report: hooks.report, Hints: hooks.hints, Ways: hooks.ways, Guard: hooks.guard, Keep: hooks.keep, Idle: idle, Logger: log.With("component", "relay")}
	if !plainNames {
		r.NamesOverHTTPS = relay.PublicNamesOverHTTPS
	}
	return r.Handle
}

// serveDNS answers DNS for zone on conn (and ln, unless nil) and serves the
// sessions that arrive in it, until ctx is cancelled. It closes both.
// others, if not nil, says under which names of others' the server is asked itself;
// twinMemory and twinMemoryClient cap what answers kept for twin queries
// take, in bytes; zero for the defaults.
func serveDNS(ctx context.Context, zone dnswire.Zone, others func() []dnswire.Zone, conn net.PacketConn, ln net.Listener, twinMemory, twinMemoryClient int64, cfg session.ServerConfig, handle func(context.Context, net.Conn), log *slog.Logger) error {
	dns, err := dnswire.NewServer(conn, dnswire.ServerConfig{
		Zone: zone, Others: others, Profile: dnswire.Native, Listener: ln, Logger: log.With("component", "dnswire"),
		TwinMemory: twinMemory, TwinMemoryPerClient: twinMemoryClient,
	})
	if err != nil {
		conn.Close()
		if ln != nil {
			ln.Close()
		}
		return err
	}
	cfg.MTU = dns.MaxPacketSize()
	cfg.MTUFor = dns.MaxPacketSizeFor
	cfg.Pace = dns.Pace

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs <- dns.Serve(ctx)
		cancel()
	}()
	go func() {
		defer wg.Done()
		errs <- session.Serve(ctx, dns.Sessions(), cfg, handle)
		cancel()
	}()
	wg.Wait()
	close(errs)
	return errors.Join(<-errs, <-errs)
}

func modeName(m string) string {
	if m == "" {
		return ModeRelay
	}
	return m
}
