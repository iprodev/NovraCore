// SPDX-License-Identifier: AGPL-3.0-or-later

// Package session holds the session stages: reliability, encryption and
// multiplexing on top of a link to one peer.
package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// NoiseKCPName is the name of the stage in profiles.
const NoiseKCPName = "noise-kcp"

// NoiseKCPSpec registers the Noise+KCP+smux session.
var NoiseKCPSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     NoiseKCPName,
	Requires: transport.CapLink,
	Provides: transport.CapTunnel,
	New:      newNoiseKCP,
}

// Protocols select the Noise prologue. "dnstt" talks to stock dnstt
// servers; "novra" (the default) to Novra servers.
const (
	ProtocolNovra = "novra"
	ProtocolDnstt = "dnstt"
)

const (
	// handshakeTimeout bounds a handshake when the caller set no deadline.
	handshakeTimeout = 30 * time.Second
	// kcpWindow is KCP's send and receive window, in packets.
	kcpWindow = 64
	// fallbackMTU is used when the link does not report its packet size.
	fallbackMTU = 1200
	// kcpMaxMTU is the largest MTU kcp-go accepts.
	kcpMaxMTU = 1500
	// kcpMinMTU leaves room for KCP's 24-byte header plus some payload.
	kcpMinMTU = 50
	// idleTimeout closes a session that hears nothing at all for this long.
	idleTimeout = 2 * time.Minute
)

// PrologueFor returns the Noise prologue of a protocol name.
func PrologueFor(protocol string) (string, error) {
	switch protocol {
	case "", ProtocolNovra:
		return noise.PrologueNovra, nil
	case ProtocolDnstt:
		return noise.PrologueDnstt, nil
	}
	return "", fmt.Errorf("session: unknown protocol %q", protocol)
}

type noiseKCPOptions struct {
	ServerKey string `json:"server_key"`
	Protocol  string `json:"protocol"`
}

// NoiseKCP is the client side of the session. It opens a link from the
// stage below on first use and transparently opens a new one when the
// session dies.
type NoiseKCP struct {
	below     transport.Linker
	serverKey []byte
	prologue  string
	logger    *slog.Logger

	mu     sync.Mutex
	cur    *clientSession
	closed bool
}

type clientSession struct {
	link net.PacketConn
	kcp  *kcp.UDPSession
	mux  *smux.Session
}

func (c *clientSession) close() {
	c.mux.Close()
	c.kcp.Close()
	c.link.Close()
}

func newNoiseKCP(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	linker, ok := below.(transport.Linker)
	if !ok {
		return nil, fmt.Errorf("session: stage below (%T) offers no link", below)
	}
	var opts noiseKCPOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	key, err := noise.ParseKey(opts.ServerKey)
	if err != nil {
		return nil, fmt.Errorf("session: server_key: %w", err)
	}
	prologue, err := PrologueFor(opts.Protocol)
	if err != nil {
		return nil, err
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &NoiseKCP{
		below:     linker,
		serverKey: key,
		prologue:  prologue,
		logger:    logger.With("component", NoiseKCPName),
	}, nil
}

func (s *NoiseKCP) Name() string                       { return NoiseKCPName }
func (s *NoiseKCP) Capabilities() transport.Capability { return transport.CapTunnel }

// Close ends the current session and refuses new streams.
func (s *NoiseKCP) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	if s.cur != nil {
		s.cur.close()
		s.cur = nil
	}
	return nil
}

// Warm establishes a session now instead of on the first stream.
func (s *NoiseKCP) Warm(ctx context.Context) error {
	_, err := s.session(ctx)
	return err
}

// OpenStream opens a stream to the server, establishing a session first if
// there is none or the last one died.
func (s *NoiseKCP) OpenStream(ctx context.Context) (net.Conn, error) {
	for attempt := 0; ; attempt++ {
		cs, err := s.session(ctx)
		if err != nil {
			return nil, err
		}
		stream, err := cs.mux.OpenStream()
		if err == nil {
			return stream, nil
		}
		s.discard(cs)
		if attempt == 1 {
			return nil, fmt.Errorf("session: open stream: %w", err)
		}
	}
}

// session returns a live session, dialing one if needed.
func (s *NoiseKCP) session(ctx context.Context) (*clientSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.cur != nil && !s.cur.mux.IsClosed() {
		return s.cur, nil
	}
	if s.cur != nil {
		s.cur.close()
		s.cur = nil
	}
	cs, err := s.dial(ctx)
	if err != nil {
		return nil, err
	}
	s.cur = cs
	return cs, nil
}

func (s *NoiseKCP) discard(cs *clientSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == cs {
		s.cur.close()
		s.cur = nil
	}
}

func (s *NoiseKCP) dial(ctx context.Context) (*clientSession, error) {
	link, err := s.below.OpenLink(ctx)
	if err != nil {
		return nil, err
	}
	mtu := fallbackMTU
	if ps, ok := link.(transport.PacketSizer); ok {
		mtu = ps.MaxPacketSize()
	}

	conn, err := kcp.NewConn2(transport.PeerAddr{}, nil, 0, 0, link)
	if err != nil {
		link.Close()
		return nil, err
	}
	if err := configureKCP(conn, mtu); err != nil {
		conn.Close()
		link.Close()
		return nil, err
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(handshakeTimeout)
	}
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	secure, err := noise.Client(conn, s.serverKey, s.prologue)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		link.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session: handshake: %w", err)
	}

	mux, err := smux.Client(secure, smuxConfig())
	if err != nil {
		conn.Close()
		link.Close()
		return nil, err
	}
	s.logger.Debug("session established", "conv", conn.GetConv(), "mtu", mtu)
	return &clientSession{link: link, kcp: conn, mux: mux}, nil
}

// ServerConfig configures Serve.
type ServerConfig struct {
	PrivateKey []byte
	Prologue   string
	// MTU is the largest packet the link carries towards clients.
	MTU int
	// MTUFor, if set, gives the largest packet for one client, when that
	// differs between clients.
	MTUFor func(client net.Addr) int
	Logger *slog.Logger
}

// Serve accepts sessions arriving on pc and calls handle, in its own
// goroutine, for every stream a client opens. It returns after ctx is
// cancelled and every session and handler has finished.
func Serve(ctx context.Context, pc net.PacketConn, cfg ServerConfig, handle func(context.Context, net.Conn)) error {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if _, err := noise.PublicKey(cfg.PrivateKey); err != nil {
		return err
	}
	ln, err := kcp.ServeConn(nil, 0, 0, pc)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.AcceptKCP()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		mtu := cfg.MTU
		if cfg.MTUFor != nil {
			mtu = cfg.MTUFor(conn.RemoteAddr())
		}
		if err := configureKCP(conn, mtu); err != nil {
			conn.Close()
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveSession(ctx, conn, cfg, handle)
		}()
	}
}

func serveSession(ctx context.Context, conn *kcp.UDPSession, cfg ServerConfig, handle func(context.Context, net.Conn)) {
	log := cfg.Logger.With("conv", conn.GetConv())
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	secure, err := noise.Server(conn, cfg.PrivateKey, cfg.Prologue)
	conn.SetDeadline(time.Time{})
	if err != nil {
		log.Debug("handshake failed", "err", err)
		return
	}
	mux, err := smux.Server(secure, smuxConfig())
	if err != nil {
		return
	}
	defer mux.Close()
	stop := context.AfterFunc(ctx, func() { mux.Close() })
	defer stop()
	log.Debug("session started")

	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		stream, err := mux.AcceptStream()
		if err != nil {
			if !errors.Is(err, smux.ErrGoAway) && !mux.IsClosed() {
				log.Debug("accept stream", "err", err)
			}
			log.Debug("session ended")
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer stream.Close()
			handle(ctx, stream)
		}()
	}
}

// configureKCP applies the settings both ends use; they match dnstt's.
func configureKCP(conn *kcp.UDPSession, mtu int) error {
	mtu = min(mtu, kcpMaxMTU)
	if mtu < kcpMinMTU {
		return fmt.Errorf("session: link MTU %d is too small", mtu)
	}
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 0, 0, 1) // default timers, no congestion window
	conn.SetWindowSize(kcpWindow, kcpWindow)
	if !conn.SetMtu(mtu) {
		return fmt.Errorf("session: KCP rejected MTU %d", mtu)
	}
	return nil
}

func smuxConfig() *smux.Config {
	cfg := smux.DefaultConfig()
	cfg.Version = 2
	cfg.KeepAliveTimeout = idleTimeout
	cfg.MaxStreamBuffer = 1 << 20
	return cfg
}
