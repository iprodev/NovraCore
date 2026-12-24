// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/websocket"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/hellos"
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
	// Servers are more of the CDN's addresses that work where the
	// server's own name does not (clean IPs): an address alone (Server's
	// port) or with its port. They and the user's own (transport.Env's
	// CDN) are tried before Server.
	Servers []string `json:"servers,omitempty"`
	// Only has Server alone tried: not the address that answered last,
	// Servers or the user's own (to check one address).
	Only bool `json:"only,omitempty"`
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
	// Hello, if given, has the ClientHello go whole behind a decoy, or with an
	// urgent byte in its name (package decoy): not with Fragment, nor ECH. What
	// it says beyond which of them is the engine's to read (Env.CDN).
	Hello *hellos.Option `json:"hello,omitempty"`
	// ECH is the ECH configuration to ask for Host with (an ECHConfigList
	// in base64, as its DNS HTTPS record gives it), by name: only the
	// configuration's public name, the CDN's, is seen on the way. Not with
	// Fragment, nor with the fingerprint of safari.
	ECH map[string]string `json:"ech,omitempty"`
}

// CDN is the client side of the session through a CDN.
type CDN struct {
	tunnel
	below    transport.StreamDialer
	places   cdnPlaces
	host     string
	location *url.URL
	tls      carrier.Options
	fragment *tlsfrag.Fragment
	hello    string // hellos.Decoy, hellos.Urgent, or neither
	ways     func() transport.CDNWays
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
	places, err := newCDNPlaces(opts.Host, server, opts.Servers, env.CDN)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: servers: %v", transport.ErrBadOptions, err)
	}
	places.only = opts.Only
	if below.Name() == carrier.DirectName {
		places.six = cdnSix(env.Names, opts.Host, server)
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
	if below.Name() == carrier.DirectName && len(opts.ECH) == 0 && opts.Hello == nil {
		def = &tlsfrag.Default
	}
	fragment, err := tlsfrag.Parse(opts.Fragment, def)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: fragment: %v", transport.ErrBadOptions, err)
	}
	ech, err := echOf(opts.ECH, opts.Host, fingerprint, fragment)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: %v", transport.ErrBadOptions, err)
	}
	form := ""
	if opts.Hello != nil {
		if err := opts.Hello.Validate(); err != nil {
			return nil, fmt.Errorf("%w: session cdn: hello: %v", transport.ErrBadOptions, err)
		}
		if fragment != nil || ech != nil {
			return nil, fmt.Errorf("%w: session cdn: hello: the ClientHello goes whole, its name as it is (fragment, ech)", transport.ErrBadOptions)
		}
		form = opts.Hello.As
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	tlsOpts := carrier.Options{Fingerprint: fingerprint, ECH: ech}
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
	places.ech = len(ech) > 0
	s := &CDN{
		below:    dialer,
		places:   places,
		host:     opts.Host,
		location: location,
		tls:      tlsOpts,
		fragment: fragment,
		hello:    form,
		ways:     env.CDN,
		keys:     ks,
		logger:   logger.With("component", CDNName),
	}
	if s.ways == nil {
		first := hellos.Initial()
		s.ways = func() transport.CDNWays { return transport.CDNWays{Names: first.Names, TTL: first.TTL} }
	}
	s.tunnel.setup(s.dial, env, s.keys, s.logger)
	return s, nil
}

// reach makes TLS to the CDN for the server's name, at one of its addresses
// (reachCDN).
func (s *CDN) reach(ctx context.Context) (net.Conn, error) {
	return reachCDN(ctx, s.places, s.logger, s.handshake, func(c net.Conn) { c.Close() })
}

// CDNProbe makes TLS to the CDN of a CDN way at at, as the way does and
// for the name it is for, through below (raw is the way's session stage's
// options), and says how long it took. Nothing is sent through it.
func CDNProbe(ctx context.Context, below transport.Stage, raw json.RawMessage, at transport.Address) (time.Duration, error) {
	st, err := newCDN(ctx, transport.Env{}, below, raw)
	if err != nil {
		return 0, err
	}
	s := st.(*CDN)
	defer s.Close()
	start := time.Now()
	conn, err := s.handshake(ctx, at)
	if err != nil {
		return 0, err
	}
	took := time.Since(start)
	conn.Close()
	return took, nil
}

// CDNWay reads a CDN way's session stage's options: the name it is for,
// and where it reaches the CDN.
func CDNWay(raw json.RawMessage) (host string, server transport.Address, err error) {
	var opts cdnOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return "", transport.Address{}, err
	}
	text := opts.Server
	if text == "" {
		text = net.JoinHostPort(opts.Host, "443")
	}
	server, err = transport.ParseAddress(text)
	return opts.Host, server, err
}

// echOf reads the ECH configuration a way through a CDN asks for host with,
// if it has one.
func echOf(configs map[string]string, host string, f carrier.Fingerprint, fragment *tlsfrag.Fragment) (map[string][]byte, error) {
	if len(configs) == 0 {
		return nil, nil
	}
	ech, err := carrier.ParseECH(configs)
	switch {
	case err != nil:
		return nil, err
	case ech[strings.ToLower(host)] == nil:
		return nil, fmt.Errorf("ech: no configuration for %s", host)
	case fragment != nil:
		return nil, errors.New("ech: the name goes encrypted, and the hello is not cut besides (fragment)")
	case f == carrier.FingerprintSafari:
		return nil, errors.New("ech: not with the fingerprint of safari, whose hello has no place for it")
	}
	return ech, nil
}

// handshake makes TLS to the CDN at at, for the server's name.
func (s *CDN) handshake(ctx context.Context, at transport.Address) (net.Conn, error) {
	var conn net.Conn
	var err error
	switch s.hello {
	case hellos.Decoy:
		conn, err = s.behindDecoy(ctx, at)
	case hellos.Urgent:
		conn, err = s.tlsOver(ctx, func(ctx context.Context) (net.Conn, error) { return urgently(ctx, s.below, at) })
	default:
		conn, err = s.tlsOver(ctx, func(ctx context.Context) (net.Conn, error) { return inPieces(ctx, s.below, at, s.fragment) })
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session cdn: TLS at %s: %w", at.String(), err)
	}
	return conn, nil
}

// tlsOver makes TLS for the server's name over what dial makes. A WebSocket
// is opened over HTTP/1.1.
func (s *CDN) tlsOver(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	conn, _, err := s.tls.DialTLS(ctx, s.host, []string{"http/1.1"}, dial)
	return conn, err
}

// inPieces is a connection to at, whose first message is cut as fragment
// says, if it is given.
func inPieces(ctx context.Context, below transport.StreamDialer, at transport.Address, fragment *tlsfrag.Fragment) (net.Conn, error) {
	raw, err := below.DialStream(ctx, at)
	if err != nil || fragment == nil {
		return raw, err
	}
	if tcp, ok := raw.(*net.TCPConn); ok {
		tcp.SetNoDelay(true)
	}
	return tlsfrag.Client(raw, *fragment), nil
}

func (s *CDN) Name() string                       { return CDNName }
func (s *CDN) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *CDN) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	for tries := 1; ; tries++ {
		l, shown, err := s.dialOnce(ctx)
		if err == nil || shown == "" || ctx.Err() != nil || !stopped(err) {
			return l, err
		}
		// Behind a decoy it answered, and was stopped with the few packets
		// after: another name is shown, while there is one.
		ways := s.ways()
		ways.Known.Failed(shown)
		if !ways.Known.Left(ways.Names) || tries >= len(ways.Names) {
			return nil, err
		}
	}
}

// dialOnce makes a connection, and opens the session's own on it. shown is the
// name a decoy showed on it, where one did, whatever became of it.
func (s *CDN) dialOnce(ctx context.Context) (l *leg, shown string, err error) {
	conn, err := s.reach(ctx)
	if err != nil {
		return nil, "", err
	}
	dl, ok := ctx.Deadline()
	if c, behind := conn.(shownConn); behind {
		shown = c.name
		if soon := time.Now().Add(2 * decoy.AnswersWithin); !ok || soon.Before(dl) {
			dl, ok = soon, true
		}
	}
	if ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	ws, err := s.open(conn)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, shown, ctx.Err()
		}
		return nil, shown, err
	}
	secure, agreed, err := s.keys.secure(ws)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, shown, handshakeError(ctx, err)
	}
	l = &leg{conn: secure, raw: conn, shown: shown, close: func() {
		ws.Close()
		conn.Close()
	}}
	return l.agreedOn(agreed), shown, nil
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
