// SPDX-License-Identifier: AGPL-3.0-or-later

// Package session holds the session stages: reliability, encryption and
// multiplexing on top of a link to one peer.
package session

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/kcp"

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
	// KCP's send window is kcpWindowBytes of data, in packets of the
	// link's size, within kcpMinWindow and kcpMaxWindow: small packets
	// (DNS answers in A or AAAA records) still keep as much in flight.
	// Each end receives up to kcpMaxWindow packets, so that a peer with
	// small packets is not held back by it.
	kcpWindowBytes = 64 << 10
	kcpMinWindow   = 64
	kcpMaxWindow   = 256
	// fallbackMTU is used when the link does not report its packet size.
	fallbackMTU = 1200
	// kcpMaxMTU is the largest MTU kcp-go accepts.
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
	s.tunnel.setup(s.dial, env, s.keys, s.logger)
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

	if c, ok := link.(transport.Classifier); ok {
		c.ClassifyWith(kcpClass)
	}
	conn, err := kcp.NewConn2(transport.PeerAddr{}, nil, 0, 0, link)
	if err != nil {
		link.Close()
		return nil, err
	}
	if d, ok := link.(transport.Departures); ok {
		conv := conn.GetConv()
		d.OnLeave(func(_ net.Addr, p []byte, waited time.Duration) {
			kcpLeft(p, waited, func(c, sn, ts uint32) {
				if c == conv {
					conn.Left(sn, ts)
				}
			})
		})
		conn.SetWaiting(func(sn uint32) bool { return d.Holds(nil, kcpKey(conv, sn)) })
	}
	if err := configureKCP(conn, mtu); err != nil {
		conn.Close()
		link.Close()
		return nil, err
	}
	if kcpOpened != nil {
		kcpOpened(conn, false)
	}

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(handshakeTimeout)
	}
	conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	secure, agreed, err := s.keys.secure(conn)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		link.Close()
		return nil, handshakeError(ctx, err)
	}
	phase.Mark(ctx, phase.Handshake)
	conv, made := conn.GetConv(), time.Now()
	s.logger.Debug("handshake made", "conv", conv, "mtu", mtu)
	var closing sync.Once
	return (&leg{conn: secure, raw: conn, close: func() {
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
	if c, ok := pc.(transport.Classifier); ok {
		c.ClassifyWith(kcpClass)
	}
	d, departs := pc.(transport.Departures)
	var served kcpSessions
	if departs {
		d.OnLeave(func(to net.Addr, p []byte, waited time.Duration) {
			conn := served.get(to)
			kcpLeft(p, waited, func(conv, sn, ts uint32) {
				if conn != nil && conv == conn.GetConv() {
					conn.Left(sn, ts)
				}
			})
		})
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
		if departs {
			to, conv := conn.RemoteAddr(), conn.GetConv()
			conn.SetWaiting(func(sn uint32) bool { return d.Holds(to, kcpKey(conv, sn)) })
			served.put(to, conn)
		}
		if kcpOpened != nil {
			kcpOpened(conn, true)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer served.drop(conn)
			serveKCP(ctx, conn, cfg, handle)
		}()
	}
}

func serveKCP(ctx context.Context, conn *kcp.UDPSession, cfg ServerConfig, handle func(context.Context, net.Conn)) {
	cfg.Logger = cfg.logger().With("conv", conn.GetConv())
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	// The client is behind resolvers: where it is, is not known.
	secured, err := HandshakeFrom(conn, cfg, "")
	conn.SetDeadline(time.Time{})
	if err != nil {
		cfg.Logger.Debug("handshake failed", "err", err)
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			// The reason is on its way; KCP drops what it has not sent
			// when closed, and over DNS it goes only when asked for.
			// KCP does not say when it has been taken, so it is given
			// a while.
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

// configureKCP applies the settings both ends use.
func configureKCP(conn *kcp.UDPSession, mtu int) error {
	mtu = min(mtu, kcpMaxMTU)
	if mtu < kcpMinMTU {
		return fmt.Errorf("session: link MTU %d is too small", mtu)
	}
	conn.SetStreamMode(true)
	conn.SetNoDelay(0, 0, 0, 1) // default timers, no congestion window
	conn.SetWindowSize(kcpSendWindow(mtu), kcpMaxWindow)
	if !conn.SetMtu(mtu) {
		return fmt.Errorf("session: KCP rejected MTU %d", mtu)
	}
	return nil
}

// kcpSendWindow is the send window, in packets, for packets of mtu bytes.
func kcpSendWindow(mtu int) int {
	return min(kcpMaxWindow, max(kcpMinWindow, kcpWindowBytes/(mtu-24)))
}

// KCP's commands and the size of a segment's header, as kcp-go writes
// them (no encryption, no FEC: Noise is over KCP).
const (
	kcpPush     = 81
	kcpAck      = 82
	kcpOverhead = 24
)

// kcpOpened, if set, is told of each KCP session opened over a link, at
// the client or the server: for tests.
var kcpOpened func(conn *kcp.UDPSession, server bool)

// kcpSessions are the sessions served over a link whose queue tells of
// departures (transport.Departures), by where each one's packets go.
type kcpSessions struct {
	mu sync.Mutex
	by map[string]*kcp.UDPSession
}

func (s *kcpSessions) put(to net.Addr, conn *kcp.UDPSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.by == nil {
		s.by = map[string]*kcp.UDPSession{}
	}
	s.by[to.String()] = conn
}

func (s *kcpSessions) get(to net.Addr) *kcp.UDPSession {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.by[to.String()]
}

func (s *kcpSessions) drop(conn *kcp.UDPSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if to := conn.RemoteAddr().String(); s.by[to] == conn {
		delete(s.by, to)
	}
}

// kcpKey is the key of segment sn of conversation conv (kcpClass).
func kcpKey(conv, sn uint32) uint64 { return uint64(conv)<<32 | uint64(sn) }

// kcpLeft is told of a packet KCP wrote as it leaves the queue of a way
// over DNS, having waited there: each segment of data in it is dated as
// sent now, so that KCP measures the round trip from when it went, not from
// when it was put in the queue, and is told to each(conv, sn, its date).
// Acknowledgements are left as they are: their dates are the other end's.
func kcpLeft(p []byte, waited time.Duration, each func(conv, sn, ts uint32)) {
	ms := uint32(waited / time.Millisecond)
	for len(p) >= kcpOverhead {
		n := binary.LittleEndian.Uint32(p[20:24])
		if uint64(n) > uint64(len(p)-kcpOverhead) {
			return
		}
		if p[4] == kcpPush {
			ts := binary.LittleEndian.Uint32(p[8:12]) + ms
			binary.LittleEndian.PutUint32(p[8:12], ts)
			each(binary.LittleEndian.Uint32(p[0:4]), binary.LittleEndian.Uint32(p[12:16]), ts)
		}
		p = p[kcpOverhead+int(n):]
	}
}

// kcpClass is what a packet KCP writes is, for the queue of a way over DNS
// (transport.PacketClass): keyed by its conversation and the segment's
// number when it carries one segment of data and nothing else, which KCP
// sends again while a copy of it may still wait; of acknowledgements alone
// when that is all it carries. A packet KCP did not write, or one of other
// segments, is neither.
func kcpClass(p []byte) transport.PacketClass {
	var c transport.PacketClass
	pushes, acks, others := 0, 0, 0
	for len(p) > 0 {
		if len(p) < kcpOverhead {
			return transport.PacketClass{}
		}
		n := binary.LittleEndian.Uint32(p[20:24])
		if uint64(n) > uint64(len(p)-kcpOverhead) {
			return transport.PacketClass{}
		}
		switch p[4] {
		case kcpPush:
			pushes++
			c.Key = kcpKey(binary.LittleEndian.Uint32(p[0:4]), binary.LittleEndian.Uint32(p[12:16]))
		case kcpAck:
			acks++
		default:
			others++
		}
		p = p[kcpOverhead+int(n):]
	}
	c.Keyed = pushes == 1 && acks == 0 && others == 0
	c.AckOnly = acks > 0 && pushes == 0 && others == 0
	if !c.Keyed {
		c.Key = 0
	}
	return c
}
