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
	"strconv"
	"strings"
	"sync"
	"time"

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
}

// CDN is the client side of the session through a CDN.
type CDN struct {
	tunnel
	below    transport.StreamDialer
	server   transport.Address
	servers  []transport.Address // the link's other addresses
	own      func() []string     // the user's (transport.Env's CDN)
	only     bool                // Server alone (cdnOptions.Only)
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
	var servers []transport.Address
	for _, a := range opts.Servers {
		at, err := cdnAddress(a, server.Port())
		if err != nil {
			return nil, fmt.Errorf("%w: session cdn: servers: %v", transport.ErrBadOptions, err)
		}
		servers = append(servers, at)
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
		servers:  servers,
		own:      env.CDN,
		only:     opts.Only,
		host:     opts.Host,
		location: location,
		tls:      tlsOpts,
		fragment: fragment,
		keys:     ks,
		logger:   logger.With("component", CDNName),
	}
	s.tunnel.setup(s.dial, env, s.keys, s.logger)
	return s, nil
}

// cdnAddress reads an address of the CDN: an IP alone (port given), or
// with its port.
func cdnAddress(a string, port uint16) (transport.Address, error) {
	if _, _, err := net.SplitHostPort(a); err != nil {
		a = net.JoinHostPort(a, strconv.Itoa(int(port)))
	}
	at, err := transport.ParseAddress(a)
	if err != nil {
		return transport.Address{}, err
	}
	if _, ok := at.IP(); !ok {
		return transport.Address{}, fmt.Errorf("%q is not an IP address", a)
	}
	return at, nil
}

// cdnGood is, by the name a CDN serves a server under, the address of it
// that last answered: tried first next time.
var cdnGood sync.Map

// cdnStagger is how long an address is given alone before the next is
// tried beside it; cdnSpread, within how long all are under way, however
// many there are.
var (
	cdnStagger = 1200 * time.Millisecond
	cdnSpread  = 6 * time.Second
)

// addresses are where the CDN is tried, in turn: the one that answered
// last, the user's own, the link's, and the server's name.
func (s *CDN) addresses() []transport.Address {
	if s.only {
		return []transport.Address{s.server}
	}
	var list []transport.Address
	seen := map[string]bool{}
	add := func(a transport.Address) {
		if k := a.String(); !seen[k] {
			seen[k] = true
			list = append(list, a)
		}
	}
	if v, ok := cdnGood.Load(s.host); ok {
		add(v.(transport.Address))
	}
	if s.own != nil {
		for _, a := range s.own() {
			if at, err := cdnAddress(a, s.server.Port()); err == nil {
				add(at)
			}
		}
	}
	for _, a := range s.servers {
		add(a)
	}
	add(s.server)
	return list
}

// reach makes TLS to the CDN for the server's name: at one of its
// addresses, each given a while alone (cdnStagger, less when there are
// many, so that all are under way within cdnSpread) before the next is
// tried beside it, the first to finish the handshake taken and
// remembered.
func (s *CDN) reach(ctx context.Context) (net.Conn, error) {
	list := s.addresses()
	if len(list) == 1 {
		return s.handshake(ctx, list[0])
	}
	stagger := min(cdnStagger, cdnSpread/time.Duration(len(list)))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		at   transport.Address
		err  error
	}
	results := make(chan result, len(list))
	started, failed := 0, 0
	// The others that finish anyway are let go.
	letGo := func(left int) {
		go func() {
			for range left {
				if o := <-results; o.conn != nil {
					o.conn.Close()
				}
			}
		}()
	}
	var errs []error
	next := time.NewTimer(0)
	defer next.Stop()
	for {
		select {
		case <-next.C:
			if started < len(list) {
				at := list[started]
				started++
				go func() {
					c, err := s.handshake(ctx, at)
					results <- result{c, at, err}
				}()
				next.Reset(stagger)
			}
		case r := <-results:
			if r.err == nil {
				cancel()
				letGo(started - failed - 1)
				if r.at != s.server {
					s.logger.Debug("the CDN answered at another of its addresses", "address", r.at.String())
				}
				cdnGood.Store(s.host, r.at)
				return r.conn, nil
			}
			failed++
			errs = append(errs, r.err)
			if failed == len(list) {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, errors.Join(errs...)
			}
			if failed == started && started < len(list) {
				// None is on its way: the next at once.
				next.Reset(0)
			}
		case <-ctx.Done():
			letGo(started - failed)
			return nil, ctx.Err()
		}
	}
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

// handshake makes TLS to the CDN at at, for the server's name.
func (s *CDN) handshake(ctx context.Context, at transport.Address) (net.Conn, error) {
	raw, err := s.below.DialStream(ctx, at)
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
		raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session cdn: TLS at %s: %w", at.String(), err)
	}
	return conn, nil
}

func (s *CDN) Name() string                       { return CDNName }
func (s *CDN) Capabilities() transport.Capability { return transport.CapTunnel }

func (s *CDN) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	conn, err := s.reach(ctx)
	if err != nil {
		return nil, err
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
	secure, agreed, err := s.keys.secure(ws)
	stop()
	conn.SetDeadline(time.Time{})
	if err != nil {
		conn.Close()
		return nil, handshakeError(ctx, err)
	}
	return (&leg{conn: secure, raw: conn, close: func() {
		ws.Close()
		conn.Close()
	}}).agreedOn(agreed), nil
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
