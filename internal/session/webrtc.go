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
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/turnc"
	"github.com/iprodev/novracore/internal/wire"
)

// WebRTCName is the name of the session over WebRTC in profiles.
const WebRTCName = "webrtc"

// WebRTCSpec registers the session over WebRTC: a data channel to a
// server that answers as a media server does, over UDP, the session in
// the channel. On a phone the channel is the browser's own (the host's
// WebRTC, Env.RTC), every packet its; elsewhere, and where the browser
// cannot open one, it is set up as Chrome sets it up.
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
	DTLS string `json:"dtls"`
	// Relays, if any, are TURN relays the server is reached through, and
	// only through them, as a browser's ICE servers.
	Relays    []Relay `json:"relays"`
	ServerKey string  `json:"server_key"`
	UserKey   string  `json:"user_key"`
}

// Relay is a TURN relay, as a browser's RTCIceServer: its URLs
// (turn:host:port?transport=udp, turns:host:443?transport=tcp) and its
// credentials.
type Relay struct {
	URLs       []string `json:"urls"`
	Username   string   `json:"username,omitempty"`
	Credential string   `json:"credential,omitempty"`
}

// relayURL is one of a relay's URLs, read.
type relayURL struct {
	addr      transport.Address
	transport string // udp or tcp
	tls       bool
}

// parseRelayURL reads turn:host:port?transport=udp (or tcp), and turns:,
// over TLS; the port is 3478, or 5349 for turns, unless given.
func parseRelayURL(u string) (relayURL, error) {
	var r relayURL
	rest, ok := strings.CutPrefix(u, "turns:")
	if ok {
		r.tls, r.transport = true, "tcp"
	} else if rest, ok = strings.CutPrefix(u, "turn:"); ok {
		r.transport = "udp"
	} else {
		return r, fmt.Errorf("%q is not a TURN URL (turn: or turns:)", u)
	}
	hostport, query, _ := strings.Cut(rest, "?")
	for _, kv := range strings.Split(query, "&") {
		if k, v, _ := strings.Cut(kv, "="); k == "transport" {
			if v != "udp" && v != "tcp" {
				return r, fmt.Errorf("%q: transport is udp or tcp", u)
			}
			r.transport = v
		}
	}
	if r.tls && r.transport != "tcp" {
		return r, fmt.Errorf("%q: turns goes over tcp", u)
	}
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		port := "3478"
		if r.tls {
			port = "5349"
		}
		hostport = net.JoinHostPort(strings.Trim(hostport, "[]"), port)
	}
	a, err := transport.ParseAddress(hostport)
	if err != nil {
		return r, fmt.Errorf("%q: %v", u, err)
	}
	r.addr = a
	return r, nil
}

// WebRTC is the client side of the session over WebRTC.
type WebRTC struct {
	tunnel
	names    *names.Resolver
	below    transport.Stage
	server   transport.Address
	peer     rtc.Peer
	relays   []Relay
	servers  string // the relays as a browser's RTCIceServers, in JSON
	host     func(ctx context.Context, answer, servers string) (net.Conn, error)
	hostOnce sync.Once
	ownOnce  sync.Once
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
	for _, r := range opts.Relays {
		if len(r.URLs) == 0 {
			return nil, fmt.Errorf("%w: session webrtc: a relay without URLs", transport.ErrBadOptions)
		}
		for _, u := range r.URLs {
			if _, err := parseRelayURL(u); err != nil {
				return nil, fmt.Errorf("%w: session webrtc: relays: %v", transport.ErrBadOptions, err)
			}
		}
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &WebRTC{names: env.Names, below: below, server: server, peer: rtc.Peer{Credentials: creds, Fingerprint: fp},
		relays: opts.Relays, keys: ks, logger: logger.With("component", WebRTCName)}
	if len(opts.Relays) > 0 {
		b, err := json.Marshal(opts.Relays)
		if err != nil {
			return nil, err
		}
		s.servers = string(b)
	}
	// The host's own WebRTC reaches the server straight, not through
	// another stage.
	if below.Name() == carrier.DirectName {
		s.host = env.RTC
	}
	s.tunnel.setup(WebRTCName, s.dial, env, s.keys, s.logger)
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
	conn, err := s.open(ctx)
	if err != nil {
		return nil, err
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

// open opens the data channel: with the device's own WebRTC where there is
// one, and it can; else with the engine's.
func (s *WebRTC) open(ctx context.Context) (net.Conn, error) {
	if s.host != nil {
		s.hostOnce.Do(func() { s.logger.Info("the device's own WebRTC opens the data channels") })
		conn, err := s.byHost(ctx)
		var why transport.RTCUnable
		if !errors.As(err, &why) {
			return conn, err
		}
		s.ownOnce.Do(func() {
			s.logger.Info("the device's own WebRTC cannot: the engine opens the data channels", "why", string(why))
		})
		phase.Moves(ctx)
	}
	if len(s.relays) > 0 {
		return s.throughRelays(ctx)
	}
	return s.straight(ctx)
}

// byHost opens the channel with the device's own WebRTC.
func (s *WebRTC) byHost(ctx context.Context) (net.Conn, error) {
	ip, err := resolveOne(ctx, s.names, s.server)
	if err != nil {
		return nil, err
	}
	answer := rtc.Answer(s.peer.Credentials, s.peer.Fingerprint, netip.AddrPortFrom(ip, s.server.Port()), "")
	conn, err := s.host(ctx, answer, s.servers)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session webrtc: the device's WebRTC: %w", err)
	}
	return conn, nil
}

// straight opens the channel with the server itself.
func (s *WebRTC) straight(ctx context.Context) (net.Conn, error) {
	pc, err := s.below.(transport.PacketDialer).DialPacket(ctx, s.server)
	if err != nil {
		return nil, err
	}
	// The socket has the one peer; DTLS needs an address for it.
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(s.server.Port())}
	st, err := rtc.Dial(ctx, peerFixed{wire.Datagrams(ctx, pc), peer}, peer, s.peer)
	if err != nil {
		if errors.Is(err, rtc.ErrNotTheServer) {
			return nil, fmt.Errorf("session webrtc: %w", err)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session webrtc: %w", err)
	}
	return st, nil
}

// resolveOne is an address's IP: itself, or the first IPv4 its name
// resolves to (else the first).
func resolveOne(ctx context.Context, r *names.Resolver, a transport.Address) (netip.Addr, error) {
	if ip, ok := a.IP(); ok {
		return ip, nil
	}
	ips, err := r.Lookup(ctx, a.Host())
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

// throughRelays opens the channel through the first relay, and the first
// of its URLs, that takes the allocation: as a browser given relays alone.
func (s *WebRTC) throughRelays(ctx context.Context) (net.Conn, error) {
	ip, err := resolveOne(ctx, s.names, s.server)
	if err != nil {
		return nil, err
	}
	peer := &net.UDPAddr{IP: ip.AsSlice(), Port: int(s.server.Port())}
	var errs []error
	for _, r := range s.relays {
		for _, u := range r.URLs {
			ru, _ := parseRelayURL(u)
			phase.Moves(ctx)
			st, err := s.throughRelay(ctx, ru, turnc.Credentials{Username: r.Username, Password: r.Credential}, peer)
			if err == nil {
				return st, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(err, rtc.ErrNotTheServer) {
				return nil, fmt.Errorf("session webrtc: %w", err)
			}
			s.logger.Debug("a relay did not carry", "relay", ru.addr.String(), "transport", ru.transport, "tls", ru.tls, "err", err)
			errs = append(errs, fmt.Errorf("%s over %s: %w", ru.addr, ru.transport, err))
		}
	}
	return nil, fmt.Errorf("session webrtc: no relay carried: %w", errors.Join(errs...))
}

// relayTry is how long one relay's URL is given to make an allocation.
const relayTry = 6 * time.Second

func (s *WebRTC) throughRelay(ctx context.Context, ru relayURL, creds turnc.Credentials, peer *net.UDPAddr) (net.Conn, error) {
	actx, cancel := context.WithTimeout(ctx, relayTry)
	defer cancel()
	relay, err := s.allocate(actx, ru, creds, peer)
	if err != nil {
		return nil, err
	}
	return rtc.Dial(ctx, relay, peer, s.peer)
}

// allocate makes an allocation for peer on the relay at ru.
func (s *WebRTC) allocate(ctx context.Context, ru relayURL, creds turnc.Credentials, peer *net.UDPAddr) (*turnc.Conn, error) {
	var car turnc.Carrier
	if ru.transport == "udp" {
		pc, err := s.below.(transport.PacketDialer).DialPacket(ctx, ru.addr)
		if err != nil {
			return nil, err
		}
		at := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(ru.addr.Port())}
		car = turnc.OverUDP(peerFixed{wire.Datagrams(ctx, pc), at}, at)
	} else {
		sd, ok := s.below.(transport.StreamDialer)
		if !ok {
			return nil, fmt.Errorf("the stage below (%T) carries no streams", s.below)
		}
		raw, err := sd.DialStream(ctx, ru.addr)
		if err != nil {
			return nil, err
		}
		if ru.tls {
			// Checked as a browser checks it: for the name, or for the
			// address (whose name is then not sent).
			cfg := &utls.Config{ServerName: ru.addr.Host()}
			tc, err := carrier.BrowserConn(raw, cfg, carrier.FingerprintChrome, nil)
			if err != nil {
				raw.Close()
				return nil, err
			}
			if dl, ok := ctx.Deadline(); ok {
				raw.SetDeadline(dl)
			}
			if err := tc.HandshakeContext(ctx); err != nil {
				raw.Close()
				return nil, err
			}
			raw.SetDeadline(time.Time{})
			raw = tc
		}
		car = turnc.OverStream(raw)
	}
	return turnc.Dial(ctx, car, creds, peer)
}
