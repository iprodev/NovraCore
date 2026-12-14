// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/transport"
)

// WebRTCName is the name of the session over WebRTC in profiles.
const WebRTCName = "webrtc"

// WebRTCSpec registers the session over WebRTC: a data channel to a
// server that answers as a media server does, over UDP, the session in
// the channel. On a phone the channel is the browser's own (the host's
// WebRTC, Env.RTC), every packet its; elsewhere it is set up as Chrome
// sets it up.
var WebRTCSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     WebRTCName,
	Requires: transport.CapDatagram,
	Provides: transport.CapTunnel,
	New:      newWebRTC,
}

type webrtcOptions struct {
	// Server is where to send, as host:port (UDP).
	Server string `json:"server"`
	// Ufrag and Pwd are the server's ICE name and password.
	Ufrag string `json:"ufrag"`
	Pwd   string `json:"pwd"`
	// DTLS is the SHA-256 of the server's DTLS certificate, 64
	// hexadecimal digits.
	DTLS      string `json:"dtls"`
	ServerKey string `json:"server_key"`
	UserKey   string `json:"user_key"`
}

// WebRTC is the client side of the session over WebRTC.
type WebRTC struct {
	tunnel
	below    transport.Stage
	server   transport.Address
	peer     rtc.Peer
	host     func(ctx context.Context, answer, servers string) (net.Conn, error)
	hostOnce sync.Once
	keys     keys
	logger   *slog.Logger
}

func newWebRTC(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	if _, ok := below.(transport.PacketDialer); !ok || !below.Capabilities().Has(transport.CapDatagram) {
		return nil, fmt.Errorf("session: stage below (%T) carries no datagrams", below)
	}
	var opts webrtcOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	server, err := transport.ParseAddress(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("%w: session webrtc: server: %v", transport.ErrBadOptions, err)
	}
	creds := rtc.Credentials{Ufrag: opts.Ufrag, Pwd: opts.Pwd}
	if err := creds.Check(); err != nil {
		return nil, fmt.Errorf("%w: session webrtc: %v", transport.ErrBadOptions, err)
	}
	fp, err := rtc.ParseFingerprint(opts.DTLS)
	if err != nil {
		return nil, fmt.Errorf("%w: session webrtc: dtls: %v", transport.ErrBadOptions, err)
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &WebRTC{below: below, server: server, peer: rtc.Peer{Credentials: creds, Fingerprint: fp},
		keys: ks, logger: logger.With("component", WebRTCName)}
	// The host's own WebRTC reaches the server straight, not through
	// another stage.
	if below.Name() == carrier.DirectName {
		s.host = env.RTC
	}
	s.tunnel.setup(s.dial, env, s.keys, s.logger)
	return s, nil
}

func (s *WebRTC) Name() string                       { return WebRTCName }
func (s *WebRTC) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *WebRTC) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	var conn net.Conn
	if s.host != nil {
		s.hostOnce.Do(func() { s.logger.Info("the device's own WebRTC opens the data channels") })
		ip, err := resolveOne(ctx, s.server)
		if err != nil {
			return nil, err
		}
		answer := rtc.Answer(s.peer.Credentials, s.peer.Fingerprint, netip.AddrPortFrom(ip, s.server.Port()), "")
		if conn, err = s.host(ctx, answer, ""); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("session webrtc: the device's WebRTC: %w", err)
		}
	} else {
		pc, err := s.below.(transport.PacketDialer).DialPacket(ctx, s.server)
		if err != nil {
			return nil, err
		}
		// The socket has the one peer; DTLS needs an address for it.
		peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(s.server.Port())}
		st, err := rtc.Dial(ctx, peerFixed{pc, peer}, peer, s.peer)
		if err != nil {
			if errors.Is(err, rtc.ErrNotTheServer) {
				return nil, fmt.Errorf("session webrtc: %w", err)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("session webrtc: %w", err)
		}
		conn = st
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	secure, agreed, err := s.keys.secure(conn)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, handshakeError(ctx, err)
	}
	return (&leg{conn: secure, raw: conn, close: func() { conn.Close() }}).agreedOn(agreed), nil
}

// resolveOne is an address's IP: itself, or the first IPv4 its name
// resolves to (else the first).
func resolveOne(ctx context.Context, a transport.Address) (netip.Addr, error) {
	if ip, ok := a.IP(); ok {
		return ip, nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", a.Host())
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("%s has no address", a.Host())
	}
	return ips[0], nil
}
