// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"crypto/ecdh"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/reality"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
)

// RealityName is the name of the reality session in profiles.
const RealityName = "reality"

// RealitySpec registers the reality session: TLS to the server, whose
// handshake is a browser's for the name of a real site the server stands
// in front of, marked so that only the server knows it for a client's
// (package reality); the session inside it.
var RealitySpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     RealityName,
	Requires: transport.CapStream,
	Provides: transport.CapTunnel,
	New:      newReality,
}

type realityOptions struct {
	// Server is where to connect, as host:port.
	Server string `json:"server"`
	// Name is the real site's name, asked for in the handshake.
	Name string `json:"name"`
	// Fingerprint is the browser whose handshake is sent: chrome (the
	// default), firefox or safari.
	Fingerprint string `json:"fingerprint"`
	// Fragment says how the ClientHello is cut into pieces, as for tls.
	Fragment  json.RawMessage `json:"fragment"`
	ServerKey string          `json:"server_key"`
	UserKey   string          `json:"user_key"`
	// Hello, if given, has the ClientHello go in two pieces, as for tls.
	Hello *hellos.Option `json:"hello,omitempty"`
}

// Reality is the client side of the reality session.
type Reality struct {
	tunnel
	below       transport.StreamDialer
	server      transport.Address
	name        string
	fingerprint carrier.Fingerprint
	fragment    *tlsfrag.Fragment
	hello       string
	ways        func() transport.CDNWays
	keys        keys
	serverKey   *ecdh.PublicKey
	logger      *slog.Logger
}

// ErrNotTheServer is what the reality session says of a server that did
// not answer as the one the link names: someone between, or the real site.
var ErrNotTheServer = errors.New("session reality: the server did not answer as the link's server (someone in between, or the real site)")

func newReality(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		return nil, fmt.Errorf("session: stage below (%T) carries no streams", below)
	}
	var opts realityOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	server, err := transport.ParseAddress(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("%w: session reality: server: %v", transport.ErrBadOptions, err)
	}
	if opts.Name == "" || net.ParseIP(opts.Name) != nil {
		return nil, fmt.Errorf("%w: session reality: name: the name of the real site is needed", transport.ErrBadOptions)
	}
	fingerprint, err := carrier.ParseFingerprint(opts.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("%w: session reality: %v", transport.ErrBadOptions, err)
	}
	if fingerprint == carrier.FingerprintGo {
		return nil, fmt.Errorf("%w: session reality: the handshake has to be a browser's", transport.ErrBadOptions)
	}
	var def *tlsfrag.Fragment
	if below.Name() == carrier.DirectName && opts.Hello == nil {
		def = &tlsfrag.Default
	}
	fragment, err := tlsfrag.Parse(opts.Fragment, def)
	if err != nil {
		return nil, fmt.Errorf("%w: session reality: fragment: %v", transport.ErrBadOptions, err)
	}
	form, err := helloForm(opts.Hello, fragment, false, false)
	if err != nil {
		return nil, fmt.Errorf("%w: session reality: %v", transport.ErrBadOptions, err)
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	serverKey, err := ecdh.X25519().NewPublicKey(ks.server)
	if err != nil {
		return nil, fmt.Errorf("%w: session reality: server_key: %v", transport.ErrBadOptions, err)
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &Reality{
		below:       dialer,
		server:      server,
		name:        opts.Name,
		fingerprint: fingerprint,
		fragment:    fragment,
		hello:       form,
		ways:        cdnWaysOf(env),
		keys:        ks,
		serverKey:   serverKey,
		logger:      logger.With("component", RealityName),
	}
	s.tunnel.setup(RealityName, s.dial, env, s.keys, s.logger)
	return s, nil
}

func (s *Reality) Name() string                       { return RealityName }
func (s *Reality) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *Reality) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	raw, err := s.below.DialStream(ctx, s.server)
	if err != nil {
		return nil, err
	}
	conn, err := s.handshake(ctx, raw)
	if err != nil {
		raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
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

// handshake makes the TLS handshake with the note in the hello, and checks
// that the server's certificate is the one only the server can make.
func (s *Reality) handshake(ctx context.Context, raw net.Conn) (net.Conn, error) {
	var authKey []byte
	verify := func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) == 0 || authKey == nil {
			return ErrNotTheServer
		}
		leaf, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return ErrNotTheServer
		}
		if leaf.SerialNumber.Cmp(reality.CertSerial(authKey, leaf.RawSubjectPublicKeyInfo)) != 0 {
			return ErrNotTheServer
		}
		return nil
	}
	cfg := &utls.Config{ServerName: s.name, InsecureSkipVerify: true, VerifyPeerCertificate: verify}
	conn, err := carrier.BrowserConn(phase.Answering(ctx, begins(raw, s.hello, s.fragment, s.ways)), cfg, s.fingerprint, nil)
	if err != nil {
		return nil, err
	}
	if authKey, err = reality.SealHello(conn, s.serverKey, time.Now()); err != nil {
		return nil, fmt.Errorf("session reality: %w", err)
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		if errors.Is(err, ErrNotTheServer) {
			return nil, ErrNotTheServer
		}
		return nil, fmt.Errorf("session reality: TLS: %w", err)
	}
	phase.Mark(ctx, phase.Handshake)
	return conn, nil
}
