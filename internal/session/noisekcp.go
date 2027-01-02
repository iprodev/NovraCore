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
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/arq"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/phase"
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

const (
	// handshakeTimeout bounds a handshake when the caller set no deadline.
	handshakeTimeout = 30 * time.Second
	// fallbackMTU is used when the link does not report its packet size.
	fallbackMTU = 1200
	// kcpMaxMTU is the largest MTU an older end, kcp-go's, accepts.
	kcpMaxMTU = 1500
	// kcpMinMTU leaves room for KCP's 24-byte header plus some payload.
	kcpMinMTU = 50
	// idleTimeout closes a session that hears nothing at all for this long.
	idleTimeout = 2 * time.Minute
	// refusalLinger is how long a refused client is given to fetch the
	// reason.
	refusalLinger = 5 * time.Second
)

type noiseKCPOptions struct {
	ServerKey string `json:"server_key"`
	// UserKey is the user's private key; links made before users existed
	// have none.
	UserKey string `json:"user_key"`
	// Protocol is read for links that name it; only "novra" is spoken.
	Protocol string `json:"protocol"`
}

// NoiseKCP is the client side of the session over a link. It opens a link
// from the stage below on first use and transparently opens a new one when
// the session dies.
type NoiseKCP struct {
	tunnel
	below  transport.Linker
	keys   keys
	logger *slog.Logger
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
	if err := checkProtocol(opts.Protocol); err != nil {
		return nil, err
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &NoiseKCP{
		below:  linker,
		keys:   ks,
		logger: logger.With("component", NoiseKCPName),
	}
	s.tunnel.setup(NoiseKCPName, s.dial, env, s.keys, s.logger)
	s.tunnel.last = true // the session Novra servers speak over DNS
	return s, nil
}

func (s *NoiseKCP) Name() string                       { return NoiseKCPName }
func (s *NoiseKCP) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *NoiseKCP) dial(ctx context.Context) (*leg, error) {
	link, err := s.below.OpenLink(ctx)
	if err != nil {
		return nil, err
	}
	mtu := fallbackMTU
	if ps, ok := link.(transport.PacketSizer); ok {
		mtu = ps.MaxPacketSize()
	}
	if mtu = min(mtu, kcpMaxMTU); mtu < kcpMinMTU {
		link.Close()
		return nil, fmt.Errorf("session: link MTU %d is too small", mtu)
	}
	conn := arq.New(1+rand.Uint32N(1<<32-1), mtu, link.LocalAddr(), transport.PeerAddr{})
	if d, ok := link.(transport.Drawer); ok {
		d.DrawFrom(conn)
	} else {
		go push(conn, link, transport.PeerAddr{}, mtu)
		go func() {
			buf := make([]byte, kcpMaxMTU)
			for {
				n, _, err := link.ReadFrom(buf)
				if err != nil {
					return
				}
				conn.Input(buf[:n])
			}
		}()
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(handshakeTimeout)
	}
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	// Each byte counts there, and how much is under way is not told by when it came.
	secure, agreed, err := s.keys.offering(conn, offers&^noise.Times)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		link.Close()
		return nil, handshakeError(ctx, err)
	}
	phase.Mark(ctx, phase.Handshake)
	conv, made := conn.Conv(), time.Now()
	s.logger.Debug("handshake made", "conv", conv, "mtu", mtu)
	var outgrown <-chan struct{}
	if o, ok := link.(transport.Outgrower); ok {
		outgrown = o.Outgrown()
	}
	var closing sync.Once
	return (&leg{conn: secure, raw: conn, outgrown: outgrown, close: func() {
		closing.Do(func() {
			conn.Close()
			link.Close()
			// So that packets a server later sees for this conv can be
			// matched to a connection this end let go.
			s.logger.Info("the KCP connection of a DNS way closed", "conv", conv,
				"lived", time.Since(made).Round(time.Second))
		})
	}}).agreedOn(agreed), nil
}

// Serve accepts sessions arriving over KCP on pc and calls handle, in its
// own goroutine, for every stream a client opens. It returns after ctx is
// cancelled and every session and handler has finished.
func Serve(ctx context.Context, pc net.PacketConn, cfg ServerConfig, handle func(context.Context, net.Conn)) error {
	if _, err := noise.PublicKey(cfg.PrivateKey); err != nil {
		return err
	}
	drawer, _ := pc.(transport.DrawerFor)
	var (
		mu    sync.Mutex
		conns = map[string]*arq.Conn{} // by the client's address
		wg    sync.WaitGroup
	)
	defer wg.Wait()
	defer func() {
		mu.Lock()
		all := slices.Collect(maps.Values(conns))
		mu.Unlock()
		for _, c := range all {
			c.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { pc.SetReadDeadline(time.Now()) })
	defer stop()
	buf := make([]byte, 64<<10)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		p, from := buf[:n], addr.String()
		mu.Lock()
		conn := conns[from]
		mu.Unlock()
		if conn != nil && conn.Input(p) {
			continue
		}
		// It is none of a connection there is. One that begins another is a new one, in the
		// place of what the client had; and anything else of one that is no more, as from a
		// client that does not know yet that the server began anew.
		conv, err := arq.Begins(p)
		if err != nil {
			continue
		}
		if conn != nil {
			conn.Close()
		}
		mtu := cfg.MTU
		if cfg.MTUFor != nil {
			mtu = cfg.MTUFor(addr)
		}
		if mtu = min(mtu, kcpMaxMTU); mtu < kcpMinMTU {
			return fmt.Errorf("session: link MTU %d is too small", mtu)
		}
		conn = arq.New(conv, mtu, pc.LocalAddr(), addr)
		mu.Lock()
		conns[from] = conn
		mu.Unlock()
		conn.OverWith(func() {
			mu.Lock()
			defer mu.Unlock()
			if conns[from] == conn {
				delete(conns, from)
				if drawer != nil {
					drawer.DrawFor(addr, nil)
				}
			}
		})
		if drawer != nil {
			drawer.DrawFor(addr, conn)
		} else {
			go push(conn, pc, addr, mtu)
		}
		conn.Input(p)
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveKCP(ctx, conn, cfg, handle)
		}()
	}
}

// push has the packets of conn go as soon as there are any, on a link that takes none from it
// but those it is given.
func push(conn *arq.Conn, link net.PacketConn, to net.Addr, mtu int) {
	wake := make(chan struct{}, 1)
	conn.WakeWith(func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	})
	for {
		select {
		case <-wake:
		case <-conn.Done():
			return
		}
		for p := conn.Next(mtu, false); p != nil; p = conn.Next(mtu, false) {
			if _, err := link.WriteTo(p, to); err != nil {
				return
			}
		}
	}
}

func serveKCP(ctx context.Context, conn *arq.Conn, cfg ServerConfig, handle func(context.Context, net.Conn)) {
	cfg.Logger = cfg.logger().With("conv", conn.Conv())
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	// The client is behind resolvers: where it is, is not known.
	secured, err := HandshakeFrom(conn, cfg, "")
	conn.SetDeadline(time.Time{})
	if err != nil {
		cfg.Logger.Debug("handshake failed", "err", err)
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			// The reason is on its way; what has not gone is dropped
			// when the connection is closed, and over DNS it goes only
			// when asked for. So it is given a while.
			t := time.NewTimer(refusalLinger)
			select {
			case <-t.C:
			case <-ctx.Done():
				t.Stop()
			}
		}
		return
	}
	Run(ctx, secured, cfg, handle)
}
