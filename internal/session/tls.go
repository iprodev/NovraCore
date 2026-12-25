// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
)

// TLSName is the name of the session over TLS in profiles.
const TLSName = "tls"

// TLSSpec registers the session over TLS: a stream to the server's port
// 443 (or another), TLS as an HTTPS site is reached, and the session inside
// it. TCP is reliable already, so there is no KCP.
var TLSSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     TLSName,
	Requires: transport.CapStream,
	Provides: transport.CapTunnel,
	New:      newTLS,
}

type tlsOptions struct {
	// Server is where to connect, as host:port.
	Server string `json:"server"`
	// Name is the name the TLS handshake asks for (SNI) and the
	// certificate is checked against. Empty: the server's host, if it is
	// a name, else none.
	Name string `json:"name"`
	// Pins are keys, each the SHA-256 of a SubjectPublicKeyInfo in
	// hexadecimal, that the server may present in place of a certificate
	// an authority signed for the name: a server's own certificate.
	Pins []string `json:"pins"`
	// Fingerprint is the browser whose handshake is imitated: chrome
	// (the default), firefox, safari or go.
	Fingerprint string `json:"fingerprint"`
	// Fragment says how the ClientHello is cut into pieces (tlsfrag):
	// false for not at all. Without it, it is cut as tlsfrag.Default says
	// when the stage below is the network itself.
	Fragment  json.RawMessage `json:"fragment"`
	ServerKey string          `json:"server_key"`
	UserKey   string          `json:"user_key"`
	// Hello, if given, has the ClientHello go in two pieces (hellos.InTwo): not
	// with Fragment.
	Hello *hellos.Option `json:"hello,omitempty"`
}

// TLS is the client side of the session over TLS.
type TLS struct {
	tunnel
	below    transport.StreamDialer
	server   transport.Address
	name     string
	tls      carrier.Options
	fragment *tlsfrag.Fragment
	hello    string
	ways     func() transport.CDNWays
	keys     keys
	logger   *slog.Logger
}

func newTLS(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		return nil, fmt.Errorf("session: stage below (%T) carries no streams", below)
	}
	var opts tlsOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	server, err := transport.ParseAddress(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("%w: session tls: server: %v", transport.ErrBadOptions, err)
	}
	name := opts.Name
	if _, isIP := server.IP(); name == "" && !isIP {
		name = server.Host()
	}
	fingerprint, err := carrier.ParseFingerprint(opts.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("%w: session tls: %v", transport.ErrBadOptions, err)
	}
	pins := make([][32]byte, len(opts.Pins))
	for i, p := range opts.Pins {
		b, err := hex.DecodeString(strings.TrimSpace(p))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("%w: session tls: pins: %q is not 64 hexadecimal digits", transport.ErrBadOptions, p)
		}
		copy(pins[i][:], b)
	}
	if name == "" && len(pins) == 0 {
		// A server known by its address alone, with no pins: its
		// certificate is checked against the address, as a browser does
		// one for an address (an IP certificate), and no name is sent.
		name = server.Host()
	}
	var def *tlsfrag.Fragment
	if below.Name() == carrier.DirectName && opts.Hello == nil {
		def = &tlsfrag.Default
	}
	fragment, err := tlsfrag.Parse(opts.Fragment, def)
	if err != nil {
		return nil, fmt.Errorf("%w: session tls: fragment: %v", transport.ErrBadOptions, err)
	}
	form, err := helloForm(opts.Hello, fragment, false, false)
	if err != nil {
		return nil, fmt.Errorf("%w: session tls: %v", transport.ErrBadOptions, err)
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &TLS{
		below:    dialer,
		server:   server,
		name:     name,
		tls:      carrier.Options{Fingerprint: fingerprint, Pins: pins},
		fragment: fragment,
		hello:    form,
		ways:     cdnWaysOf(env),
		keys:     ks,
		logger:   logger.With("component", TLSName),
	}
	s.tunnel.setup(s.dial, env, s.keys, s.logger)
	return s, nil
}

func (s *TLS) Name() string                       { return TLSName }
func (s *TLS) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *TLS) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	raw, err := s.below.DialStream(ctx, s.server)
	if err != nil {
		return nil, err
	}
	conn, _, err := s.tls.HandshakeTLS(ctx, begins(raw, s.hello, s.fragment, s.ways), s.name, nil)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session: TLS: %w", err)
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
