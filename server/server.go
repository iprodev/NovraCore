// SPDX-License-Identifier: AGPL-3.0-or-later

// Package server runs the server side of a Novra DNS tunnel: it answers
// DNS for the tunnel zone, terminates sessions, and relays or pipes each
// stream.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/hostdns"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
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
	// Protocol is ProtocolNovra or ProtocolDnstt. It selects both the
	// DNS wire profile and the Noise prologue.
	Protocol string
	Mode     string
	Upstream string
	Policy   Policy
	Logger   *slog.Logger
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
	if _, err := profileFor(c.Protocol); err != nil {
		return fmt.Errorf("%w: %v", ErrConfig, err)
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

func profileFor(protocol string) (dnswire.Profile, error) {
	switch protocol {
	case "", session.ProtocolNovra:
		return dnswire.Native, nil
	case session.ProtocolDnstt:
		return dnswire.Compat, nil
	}
	return nil, fmt.Errorf("unknown protocol %q", protocol)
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
	return Serve(ctx, cfg, conn, ln)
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
	profile, _ := profileFor(cfg.Protocol)
	prologue, _ := session.PrologueFor(cfg.Protocol)

	dns, err := dnswire.NewServer(conn, dnswire.ServerConfig{
		Zone: zone, Profile: profile, Listener: ln, Logger: log.With("component", "dnswire"),
	})
	if err != nil {
		closeAll()
		return err
	}

	var handle func(context.Context, net.Conn)
	if cfg.Mode == ModePipe {
		p := &relay.Pipe{Upstream: cfg.Upstream, Logger: log.With("component", "pipe")}
		handle = p.Handle
	} else {
		r := &relay.Server{Policy: cfg.Policy, Logger: log.With("component", "relay")}
		handle = r.Handle
	}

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
		errs <- session.Serve(ctx, dns.Sessions(), session.ServerConfig{
			PrivateKey: cfg.PrivateKey,
			Prologue:   prologue,
			MTU:        dns.MaxPacketSize(),
			MTUFor:     dns.MaxPacketSizeFor,
			Logger:     log.With("component", "session"),
		}, handle)
		cancel()
	}()
	log.Info("serving", "zone", zone.String(), "listen", conn.LocalAddr().String(),
		"protocol", protocolName(cfg.Protocol), "mode", modeName(cfg.Mode))
	wg.Wait()
	close(errs)
	return errors.Join(<-errs, <-errs)
}

// profileID derives a valid profile ID from a zone: dots become hyphens and
// the result is cut to the 64 characters an ID may hold.
func profileID(z dnswire.Zone) string {
	id := strings.ReplaceAll(z.String(), ".", "-")
	if len(id) > 64 {
		id = id[:64]
	}
	return strings.TrimRight(id, "-")
}

func protocolName(p string) string {
	if p == "" {
		return session.ProtocolNovra
	}
	return p
}

func modeName(m string) string {
	if m == "" {
		return ModeRelay
	}
	return m
}

// LinkOptions describe the client profile for a server.
type LinkOptions struct {
	Name      string
	Zone      string
	PublicKey []byte
	Protocol  string
	// Exit is ExitRelay (the default) or ExitSOCKS5.
	Exit string
	// Resolvers are given in any form carrier.ParseResolver reads.
	Resolvers []string
	// Stealth makes the client's query names shorter and less regular,
	// at the cost of most of its upstream capacity.
	Stealth bool
	// Record is the type of record answers come in: "txt" (the default)
	// or "aaaa".
	Record string
}

// ClientProfile returns the profile a client needs to reach this server.
func ClientProfile(o LinkOptions) (config.Profile, error) {
	zone, err := dnswire.ParseZone(o.Zone)
	if err != nil {
		return config.Profile{}, err
	}
	profile, err := profileFor(o.Protocol)
	if err != nil {
		return config.Profile{}, err
	}
	if len(o.PublicKey) != noise.KeySize {
		return config.Profile{}, noise.ErrBadKey
	}
	if len(o.Resolvers) == 0 {
		return config.Profile{}, errors.New("server: at least one resolver is needed")
	}
	resolvers := make([]string, len(o.Resolvers))
	for i, r := range o.Resolvers {
		e, err := carrier.ParseResolver(r)
		if err != nil {
			return config.Profile{}, err
		}
		resolvers[i] = e.String()
	}
	exitType := o.Exit
	if exitType == "" {
		exitType = "relay"
	}
	name := o.Name
	if name == "" {
		name = zone.String()
	}

	stage := func(v map[string]any) (config.Stage, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return config.Stage{}, err
		}
		var s config.Stage
		err = json.Unmarshal(raw, &s)
		return s, err
	}
	exitStage, err := stage(map[string]any{"type": exitType})
	if err != nil {
		return config.Profile{}, err
	}
	sessionStage, err := stage(map[string]any{
		"type": "noise-kcp", "server_key": noise.FormatKey(o.PublicKey), "protocol": protocolName(o.Protocol),
	})
	if err != nil {
		return config.Profile{}, err
	}
	wire := map[string]any{"type": "dns", "zone": zone.String(), "profile": profile.Name()}
	if o.Stealth {
		wire["stealth"] = true
	}
	record, err := dnswire.RecordByName(o.Record)
	if err != nil {
		return config.Profile{}, err
	}
	if record != dnswire.RecordTXT {
		wire["record"] = record.String()
	}
	wireStage, err := stage(wire)
	if err != nil {
		return config.Profile{}, err
	}
	carrierStage, err := stage(map[string]any{"type": carrier.DNSName, "resolvers": resolvers})
	if err != nil {
		return config.Profile{}, err
	}

	p := config.Profile{
		Schema: config.SchemaVersion,
		ID:     profileID(zone),
		Name:   name,
		Chains: []config.Chain{{Exit: exitStage, Session: &sessionStage, Wire: &wireStage, Carrier: carrierStage}},
	}
	return p, p.Validate()
}
