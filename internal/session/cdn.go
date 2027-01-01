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

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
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
	// Hello, if given, has the ClientHello go behind a decoy, with an urgent byte
	// in its name, or in two pieces (package decoy): not with Fragment, nor ECH.
	// What it says beyond which of them is the engine's to read (Env.CDN).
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
	helloTLS
	places   cdnPlaces
	location *url.URL
	keys     keys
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
	form, err := helloForm(opts.Hello, fragment, true, ech != nil)
	if err != nil {
		return nil, fmt.Errorf("%w: session cdn: %v", transport.ErrBadOptions, err)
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
		helloTLS: helloTLS{
			way: CDNName, below: dialer, host: opts.Host, tls: tlsOpts, fragment: fragment, hello: form, ways: cdnWaysOf(env),
			logger: logger.With("component", CDNName),
		},
		places:   places,
		location: location,
		keys:     ks,
	}
	s.tunnel.asks = true
	s.resumes(tlsOpts, []byte(opts.CA))
	s.tunnel.setup(CDNName, s.dial, env, s.keys, s.logger)
	return s, nil
}

// reach makes TLS to the CDN for the server's name, at one of its addresses
// (reachCDN).
func (s *CDN) reach(ctx context.Context) (net.Conn, cdnAt, error) {
	return reachCDN(ctx, s.places, s.logger, s.shake, func(c net.Conn) { c.Close() })
}

// shake makes TLS to the CDN at at. A WebSocket is opened over HTTP/1.1.
func (s *CDN) shake(ctx context.Context, at transport.Address) (net.Conn, error) {
	conn, _, err := s.handshake(ctx, at, []string{"http/1.1"})
	return conn, err
}

// CDNAsk is how the CDN is asked at one of its addresses whether it answers there: for Name, or,
// if that is empty, for the name that the way is for; its first message going in Form (hellos), or,
// if that is empty, as the way's does.
type CDNAsk struct{ Name, Form string }

// CDNProbe makes TLS to the CDN of a CDN way at at, asked so, through below (raw is the way's
// session stage's options), checks that it answers with a certificate for the name, and says how
// long it took. Nothing is sent through it.
func CDNProbe(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage, at transport.Address, ask CDNAsk) (time.Duration, error) {
	st, err := newCDN(ctx, env, below, raw)
	if err != nil {
		return 0, err
	}
	s := st.(*CDN)
	defer s.Close()
	if ask.Name != "" {
		s.host, s.keeps = ask.Name, "" // nothing is gone on with
	}
	if ask.Form != "" {
		s.hello, s.fragment, s.tls.ECH = ask.Form, nil, nil
	}
	start := time.Now()
	conn, err := s.shake(ctx, at)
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

func (s *CDN) Name() string                       { return CDNName }
func (s *CDN) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *CDN) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	return s.eachName(ctx, s.dialOnce)
}

// refusedMost is how many of a CDN's addresses are tried, one after another, that do not
// pass on what comes for the server's name.
const refusedMost = 3

// dialOnce makes a connection, and opens the session's own on it. shown is the
// name a decoy showed on it, where one did, whatever became of it.
func (s *CDN) dialOnce(ctx context.Context) (l *leg, shown string, err error) {
	for tries := 1; ; tries++ {
		l, shown, err = s.dialAt(ctx)
		if !refusesName(err) || tries >= refusedMost || ctx.Err() != nil {
			return l, shown, err
		}
	}
}

// dialAt is dialOnce at the address that is next: what came of that is noted for those
// after.
func (s *CDN) dialAt(ctx context.Context) (l *leg, shown string, err error) {
	conn, at, err := s.reach(ctx)
	if err != nil {
		return nil, "", err
	}
	shown, until := shownOn(conn)
	if dl, ok := ctx.Deadline(); ok && (until.IsZero() || dl.Before(until)) {
		until = dl
	}
	conn.SetDeadline(until)
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	d := shortOf(ctx)
	begun, asked := s.keys.begin(d), time.Now()
	ws, answer, err := s.open(conn, begun, func() {
		if c, ok := wire.Of(ctx).Count(); ok && d != nil {
			d.asked.Store(int32(c.Passed))
		}
	})
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, shown, ctx.Err()
		}
		if status := (*statusError)(nil); !errors.As(err, &status) || refusesName(err) {
			at.failed(refusesName(err))
		}
		return nil, shown, err
	}
	var secure *noise.Conn
	var agreed noise.Features
	if answer != nil {
		secure, agreed, err = begun.Finish(&behind{ws, answer}, asked)
	} else {
		secure, agreed, err = s.keys.secure(ws)
	}
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		if begun != nil && ctx.Err() == nil {
			d.unheard.Store(true)
		}
		if err = handshakeError(ctx, err); ctx.Err() == nil && stopped(err) {
			at.failed(false)
		}
		return nil, shown, err
	}
	at.answered()
	l = &leg{conn: secure, raw: conn, shown: shown, said: answer != nil, ticket: resumed(conn), dear: s.dear(conn), close: func() {
		ws.Close()
		conn.Close()
	}}
	return l.agreedOn(agreed), shown, nil
}

// open opens the WebSocket on conn, with begun, if there is one, in the request, and calls
// asked once that has gone; answer is the server's to begun, nil where it did not take it.
func (s *CDN) open(conn net.Conn, begun *noise.Begun, asked func()) (ws *websocket.Conn, answer []byte, err error) {
	origin := &url.URL{Scheme: "https", Host: s.host}
	cfg := &websocket.Config{
		Location: s.location,
		Origin:   origin,
		Version:  websocket.ProtocolVersionHybi13,
		Header:   http.Header{"User-Agent": {cdnUserAgent}, "Cache-Control": {"no-cache"}, "Pragma": {"no-cache"}},
	}
	if begun != nil {
		cfg.Header.Set("Cookie", earlyCookie+"="+earlyText.EncodeToString(begun.First))
	}
	on := &headed{Conn: conn, asked: asked}
	ws, err = websocket.NewClient(cfg, on)
	status, answer := on.response()
	if err != nil {
		err = fmt.Errorf("session cdn: the WebSocket was not opened (is the path right, and the CDN's WebSockets on?): %w", err)
		if status != 0 {
			err = &statusError{status, fmt.Errorf("%w (%d)", err, status)}
		}
		return nil, nil, err
	}
	ws.PayloadType = websocket.BinaryFrame
	if begun == nil {
		answer = nil
	}
	return ws, answer, nil
}
