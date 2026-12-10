// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/xtaci/smux"
	"golang.org/x/net/websocket"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
)

// CDNName is the name of the session through a CDN in profiles.
const CDNName = "cdn"

// CDNSpec registers the session through a CDN: TLS to the CDN for the
// name it serves the server under, a WebSocket on the server's path, and
// the session inside it. The CDN's certificate is checked as a browser
// checks it.
var CDNSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     CDNName,
	Requires: transport.CapStream,
	Provides: transport.CapTunnel,
	New:      newCDN,
}

// cdnUserAgent is what the WebSocket's request says it comes from: the
// browser whose handshake is imitated, as near as it matters.
const cdnUserAgent = "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"

type cdnOptions struct {
	// Server is where the CDN is reached, as host:port: its address for
	// Host, or another of its addresses.
	Server string `json:"server"`
	// Host is the name the CDN serves the server under.
	Host string `json:"host"`
	// Path is the WebSocket's path.
	Path string `json:"path"`
	// Fingerprint is the browser whose handshake is imitated: chrome (the
	// default), firefox, safari or go.
	Fingerprint string `json:"fingerprint"`
	// Fragment says how the ClientHello is cut into pieces, as for tls.
	Fragment  json.RawMessage `json:"fragment"`
	ServerKey string          `json:"server_key"`
	UserKey   string          `json:"user_key"`
	// CA, in PEM, are certificate authorities trusted beside the system's:
	// for a CDN of one's own.
	CA string `json:"ca"`
}

// CDN is the client side of the session through a CDN.
type CDN struct {
	tunnel
	below    transport.StreamDialer
	server   transport.Address
	host     string
	location *url.URL
	tls      carrier.Options
	fragment *tlsfrag.Fragment
	keys     keys
	logger   *slog.Logger
}

func newCDN(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		return nil, fmt.Errorf("session: stage below (%T) carries no streams", below)
	}
	var opts cdnOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	if opts.Host == "" || net.ParseIP(opts.Host) != nil || strings.ContainsAny(opts.Host, " /:") {
		return nil, fmt.Errorf("%w: session cdn: host: the name the CDN serves the server under", transport.ErrBadOptions)
	}
	if !strings.HasPrefix(opts.Path, "/") {
		return nil, fmt.Errorf("%w: session cdn: path: the WebSocket's path, beginning with /", transport.ErrBadOptions)
	}
	serverText := opts.Server
	if serverText == "" {
		serverText = net.JoinHostPort(opts.Host, "443")
	}
	server, err := transport.ParseAddress(serverText)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: server: %v", transport.ErrBadOptions, err)
	}
	location, err := url.Parse("wss://" + opts.Host + opts.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: path: %v", transport.ErrBadOptions, err)
	}
	fingerprint, err := carrier.ParseFingerprint(opts.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: %v", transport.ErrBadOptions, err)
	}
	var def *tlsfrag.Fragment
	if below.Name() == carrier.DirectName {
		def = &tlsfrag.Default
	}
	fragment, err := tlsfrag.Parse(opts.Fragment, def)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: fragment: %v", transport.ErrBadOptions, err)
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	tlsOpts := carrier.Options{Fingerprint: fingerprint}
	if opts.CA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(opts.CA)) {
			return nil, fmt.Errorf("%w: session cdn: ca: no certificate in PEM", transport.ErrBadOptions)
		}
		tlsOpts.Roots = roots
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &CDN{
		below:    dialer,
		server:   server,
		host:     opts.Host,
		location: location,
		tls:      tlsOpts,
		fragment: fragment,
		keys:     ks,
		logger:   logger.With("component", CDNName),
	}
	s.tunnel.dial = s.dial
	return s, nil
}

func (s *CDN) Name() string                       { return CDNName }
func (s *CDN) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *CDN) dial(ctx context.Context) (*clientSession, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	raw, err := s.below.DialStream(ctx, s.server)
	if err != nil {
		return nil, err
	}
	stream := raw
	if s.fragment != nil {
		if tcp, ok := raw.(*net.TCPConn); ok {
			tcp.SetNoDelay(true)
		}
		stream = tlsfrag.Client(raw, *s.fragment)
	}
	// A WebSocket is opened over HTTP/1.1.
	conn, _, err := s.tls.HandshakeTLS(ctx, stream, s.host, []string{"http/1.1"})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session cdn: TLS: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	ws, err := s.open(conn)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	secure, err := s.keys.secure(ws)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, handshakeError(ctx, err)
	}
	mux, err := smux.Client(secure, smuxConfig())
	if err != nil {
		conn.Close()
		return nil, err
	}
	s.logger.Debug("session established")
	return &clientSession{mux: mux, close: func() {
		mux.Close()
		ws.Close()
		conn.Close()
	}}, nil
}

// open opens the WebSocket on conn.
func (s *CDN) open(conn net.Conn) (*websocket.Conn, error) {
	origin := &url.URL{Scheme: "https", Host: s.host}
	cfg := &websocket.Config{
		Location: s.location,
		Origin:   origin,
		Version:  websocket.ProtocolVersionHybi13,
		Header:   http.Header{"User-Agent": {cdnUserAgent}, "Cache-Control": {"no-cache"}, "Pragma": {"no-cache"}},
	}
	ws, err := websocket.NewClient(cfg, conn)
	if err != nil {
		return nil, fmt.Errorf("session cdn: the WebSocket was not opened (is the path right, and the CDN's WebSockets on?): %w", err)
	}
	ws.PayloadType = websocket.BinaryFrame
	return ws, nil
}
