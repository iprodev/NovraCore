// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/http2"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/phase"
	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/quicgo/http3"
	"github.com/iprodev/novracore/internal/tlsfrag"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
)

// XHTTPName is the name of the session over plain HTTP requests in
// profiles.
const XHTTPName = "xhttp"

// XHTTPSpec registers the session over HTTP requests: what comes down is
// the body of one long GET, what goes up goes in POSTs, each with its
// place in the stream (packet-up), or in the body of one POST that stays
// open (stream-up). It goes over HTTP/2 or HTTP/1.1, to the server itself
// or through a CDN, which sees requests of a web application.
var XHTTPSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     XHTTPName,
	Requires: transport.CapStream,
	Provides: transport.CapTunnel,
	New:      newXHTTP,
}

// The ways bytes go up.
const (
	XHTTPPacketUp = "packet-up"
	XHTTPStreamUp = "stream-up"
)

const (
	// xhttpMaxPost is the most a POST of packet-up carries. The server has
	// nothing of one before it has it whole, and so one carries no more than
	// goes up in xhttpPostFor, as POSTs were found to: xhttpFirstPost before
	// that is known, and xhttpLeastPost at the least.
	xhttpMaxPost   = 256 << 10
	xhttpFirstPost = 16 << 10
	xhttpLeastPost = 8 << 10
	xhttpPostFor   = 250 * time.Millisecond
	// xhttpPosts is how many POSTs may be under way at once; and, where all go
	// over one connection, xhttpPostsFull how many as long as each that goes
	// beside so many is as large as a POST is to be.
	xhttpPosts     = 4
	xhttpPostsFull = 16
	// xhttpBuffer bounds what waits to go up, or to be read.
	xhttpBuffer = 4 << 20
	// XHTTPContentType is what the server says its long answer is: a
	// stream of events, which CDNs pass on as it comes instead of
	// keeping it until it ends.
	XHTTPContentType = "text/event-stream"
)

type xhttpOptions struct {
	// Server is where the server, or the CDN, is reached, as host:port.
	Server string `json:"server"`
	// Servers are more of the CDN's addresses, for a way through one
	// (Host), as for cdn: they and the user's own (transport.Env's CDN)
	// are tried before Server.
	Servers []string `json:"servers,omitempty"`
	// Host is the name a CDN serves the server under: asked for in the
	// handshake and the requests, and checked as a browser checks it.
	Host string `json:"host"`
	// Name is the name asked for in the handshake with the server itself;
	// Pins its certificate's keys, as for tls.
	Name string   `json:"name"`
	Pins []string `json:"pins"`
	// Path is the server's secret path.
	Path string `json:"path"`
	// Mode is how bytes go up: packet-up or stream-up; stream-up over
	// HTTP/2 to the server itself, packet-up otherwise, if not given.
	Mode        string          `json:"mode"`
	Fingerprint string          `json:"fingerprint"`
	Fragment    json.RawMessage `json:"fragment"`
	ServerKey   string          `json:"server_key"`
	UserKey     string          `json:"user_key"`
	// CA, in PEM, are certificate authorities trusted beside the system's.
	CA string `json:"ca"`
	// Plain has the requests go to the server itself as plain HTTP/1.1,
	// without TLS: a filter sees web requests and their answers, not a
	// TLS handshake. What they carry is sealed all the same, and the
	// server is known by its key (server_key), as on every way. Host,
	// Name, Pins, CA, Fingerprint and Fragment are for TLS, and stream-up
	// for HTTP/2: they are not taken with it.
	Plain bool `json:"plain"`
	// HTTP3 has the requests go over HTTP/3, QUIC over UDP, as a
	// browser's go to a site that offers it: to the server itself, which
	// listens on UDP as well, or to a CDN. Not with Plain.
	HTTP3 bool `json:"http3"`
	// First is what is sent before QUIC's first packet, with HTTP3, as for
	// quic: udpway.FirstSTUN, as a call begins, udpway.FirstDNS, a DNS query,
	// udpway.FirstOwn, what was written for the network, or nothing if empty.
	First string `json:"first,omitempty"`
	// Hello, if given, says how the ClientHello goes, as for cdn, or, with Waits,
	// for tls: not with HTTP3, nor Plain.
	Hello *hellos.Option `json:"hello,omitempty"`
	Waits bool           `json:"waits,omitempty"`
	// ECH is the ECH configuration to ask a CDN for Host with, as for
	// cdn, over HTTP/3 too.
	ECH map[string]string `json:"ech,omitempty"`
}

// XHTTP is the client side of the session over HTTP requests.
type XHTTP struct {
	tunnel
	helloTLS           // of host, the name asked for in the handshake
	places   cdnPlaces // where it is reached: the server alone, but through a CDN
	asked    string    // the Host of the requests
	viaCDN   bool
	plain    bool // plain HTTP/1.1, without TLS
	path     string
	mode     string
	keys     keys
	// http3: the requests go over HTTP/3, with h3 as the TLS of its QUIC, and
	// what first says ahead of that.
	http3 bool
	h3    *tls.Config
	first string
	// names and limits are for its sockets, where they are the device's own (direct).
	direct bool
	names  *names.Resolver
	limits func() *udpway.Limits // transport.Env.H3Limits
	firsts func() transport.Firsts
}

func newXHTTP(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	dialer, ok := below.(transport.StreamDialer)
	if !ok || !below.Capabilities().Has(transport.CapStream) {
		return nil, fmt.Errorf("session: stage below (%T) carries no streams", below)
	}
	var opts xhttpOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: session xhttp: %s", transport.ErrBadOptions, fmt.Sprintf(format, a...))
	}
	if !strings.HasPrefix(opts.Path, "/") || strings.ContainsAny(opts.Path, " ?#") {
		return nil, bad("path: the server's path, beginning with /")
	}
	switch opts.Mode {
	case "", XHTTPPacketUp, XHTTPStreamUp:
	default:
		return nil, bad("mode: want %s or %s", XHTTPPacketUp, XHTTPStreamUp)
	}
	serverText := opts.Server
	if serverText == "" && opts.Host != "" {
		serverText = net.JoinHostPort(opts.Host, "443")
	}
	server, err := transport.ParseAddress(serverText)
	if err != nil {
		return nil, bad("server: %v", err)
	}
	if opts.Plain {
		switch {
		case opts.Host != "":
			return nil, bad("plain is for the server itself: a CDN is reached over TLS (host)")
		case opts.Name != "" || len(opts.Pins) > 0 || opts.CA != "" || opts.Fingerprint != "":
			return nil, bad("name, pins, ca and fingerprint are for TLS, and plain has none")
		case len(opts.Fragment) > 0 && string(opts.Fragment) != "null":
			return nil, bad("fragment cuts a TLS ClientHello, and plain has none")
		case opts.Mode == XHTTPStreamUp:
			return nil, bad("mode: %s needs HTTP/2, which goes over TLS; plain sends %s", XHTTPStreamUp, XHTTPPacketUp)
		case opts.HTTP3:
			return nil, bad("http3 goes over QUIC, which has TLS; plain has none")
		case opts.Hello != nil:
			return nil, bad("hello is for a TLS ClientHello, and plain has none")
		}
	}
	if opts.Host == "" && (len(opts.Servers) > 0 || len(opts.ECH) > 0) {
		return nil, bad("servers and ech are for a way through a CDN (host)")
	}
	if opts.First != "" && (!opts.HTTP3 || !udpway.ValidFirst(opts.First)) {
		return nil, bad("first: %q is not %s, %s or %s, before HTTP/3 (http3)", opts.First, udpway.FirstSTUN, udpway.FirstDNS, udpway.FirstOwn)
	}
	fingerprint, err := carrier.ParseFingerprint(opts.Fingerprint)
	if err != nil {
		return nil, bad("%v", err)
	}
	var def *tlsfrag.Fragment
	if below.Name() == carrier.DirectName && !opts.Plain && !opts.HTTP3 && len(opts.ECH) == 0 && opts.Hello == nil {
		def = &tlsfrag.Default
	}
	fragment, err := tlsfrag.Parse(opts.Fragment, def)
	if err != nil {
		return nil, bad("fragment: %v", err)
	}
	if opts.HTTP3 && (fragment != nil || opts.Hello != nil) {
		return nil, bad("fragment and hello are for the ClientHello of TCP; http3's goes in QUIC")
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	ech, err := echOf(opts.ECH, opts.Host, fingerprint, fragment)
	if err != nil {
		return nil, bad("%v", err)
	}
	form, err := helloForm(opts.Hello, fragment, true, ech != nil)
	if err != nil {
		return nil, bad("%v", err)
	}
	tlsOpts := carrier.Options{Fingerprint: fingerprint, ECH: ech}
	for _, p := range opts.Pins {
		b, err := hex.DecodeString(p)
		if err != nil || len(b) != 32 {
			return nil, bad("pins: %q is not 64 hexadecimal digits", p)
		}
		tlsOpts.Pins = append(tlsOpts.Pins, [32]byte(b))
	}
	if opts.CA != "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM([]byte(opts.CA)) {
			return nil, bad("ca: no certificate in PEM")
		}
		tlsOpts.Roots = roots
	}
	s := &XHTTP{
		helloTLS: helloTLS{way: XHTTPName, below: dialer, tls: tlsOpts, fragment: fragment, hello: form, ways: cdnWaysOf(env), straight: opts.Host == ""},
		places:   cdnPlaces{server: server, only: true},
		path:     strings.TrimSuffix(opts.Path, "/"), mode: opts.Mode, keys: ks, http3: opts.HTTP3, first: opts.First,
		direct: below.Name() == carrier.DirectName, names: env.Names, limits: env.H3Limits, firsts: env.Firsts,
	}
	switch {
	case opts.Plain:
		// The server is known by its key; the requests name it as a
		// browser does, without port 80.
		s.plain, s.asked = true, server.String()
		if server.Port() == 80 {
			s.asked = server.Host()
			if strings.Contains(s.asked, ":") {
				s.asked = "[" + s.asked + "]"
			}
		}
	case opts.Host != "":
		if net.ParseIP(opts.Host) != nil || strings.ContainsAny(opts.Host, " /:") {
			return nil, bad("host: the name the CDN serves the server under")
		}
		s.asked, s.host, s.viaCDN = opts.Host, opts.Host, true
		if s.places, err = newCDNPlaces(opts.Host, server, opts.Servers, env.CDN); err != nil {
			return nil, bad("servers: %v", err)
		}
		if below.Name() == carrier.DirectName {
			s.places.six = cdnSix(env.Names, opts.Host, server)
		}
		s.places.udp, s.places.ech = opts.HTTP3, len(tlsOpts.ECH) > 0
	default:
		s.host = opts.Name
		if _, isIP := server.IP(); s.host == "" && !isIP {
			s.host = server.Host()
		}
		s.asked = s.host
		if s.host == "" && len(tlsOpts.Pins) == 0 {
			// Checked against the address, with no name sent (an IP
			// certificate); the requests name the address.
			s.host = server.Host()
		}
		if s.asked == "" {
			s.asked = server.String()
		}
	}
	if s.http3 {
		if _, ok := below.(transport.PacketDialer); !ok {
			return nil, fmt.Errorf("session xhttp: http3: the stage below (%T) carries no datagrams", below)
		}
		s.h3 = h3TLS(s.host, tlsOpts)
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s.logger = logger.With("component", XHTTPName)
	if !s.plain && !s.http3 {
		s.resumes(tlsOpts, []byte(opts.CA))
	}
	s.tunnel.part = xhttpPart
	s.tunnel.setup(XHTTPName, s.dial, env, s.keys, s.logger)
	return s, nil
}

// h3TLS is the TLS of the engine's own QUIC for HTTP/3 to name: checked
// as a browser checks it, or by its key's pin.
func h3TLS(name string, o carrier.Options) *tls.Config {
	cfg := &tls.Config{ServerName: name, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, RootCAs: o.Roots}
	if len(o.Pins) == 0 {
		return cfg
	}
	// A leaf whose key is pinned passes; any other must be signed for
	// the name by an authority, as without pins.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("session xhttp: the server showed no certificate")
		}
		pin := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
		if slices.Contains(o.Pins, pin) {
			return nil
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		if _, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: o.Roots, Intermediates: inter, DNSName: name}); err != nil {
			return fmt.Errorf("session xhttp: the server's certificate is not the one the link names, and %w", err)
		}
		return nil
	}
	return cfg
}

func (s *XHTTP) Name() string                       { return XHTTPName }
func (s *XHTTP) Capabilities() transport.Capability { return transport.CapTunnel }

// xhttpConnection is one connection to the server or the CDN: where it
// goes, and what is spoken on it.
type xhttpConnection struct {
	net.Conn
	at    transport.Address
	proto string
}

// connect makes one TLS connection to the server or the CDN at at, offering
// protocols; a plain connection, of HTTP/1.1, where the way is plain.
func (s *XHTTP) connect(ctx context.Context, at transport.Address, protocols []string) (*xhttpConnection, error) {
	if s.plain {
		raw, err := s.below.DialStream(ctx, at)
		if err != nil {
			return nil, err
		}
		return &xhttpConnection{raw, at, "http/1.1"}, nil
	}
	conn, proto, err := s.handshake(ctx, at, protocols)
	if err != nil {
		return nil, err
	}
	return &xhttpConnection{conn, at, proto}, nil
}

// h3PortLeast is how long a way over HTTP/3 uses a port of the device's at the least,
// where it goes on over another before the network stops it: Cloudflare gives a
// connection up that changes it several times a second, and one in some twenty changes
// that come 1.5 s apart, and none of those 2 and 3 s apart (ech.yml, December 2026).
const h3PortLeast = 2 * time.Second

// h3Connection is one QUIC connection, and what is under it.
type h3Connection struct {
	conn  *quic.Conn
	under []io.Closer
	// ports is what goes on over another port of the device's; nil where it cannot.
	ports ports
	// first is the name of what went ahead, where that was written for the network.
	first string
}

// connectH3 makes one QUIC connection to the server or the CDN at at. Where
// the server refuses the ECH configuration it was asked with and gives
// another, it is asked once more, with that. b is what goes first, where that was
// written for the network.
func (s *XHTTP) connectH3(ctx context.Context, at transport.Address, tlsCfg *tls.Config, qcfg *quic.Config, b beginning) (h3Connection, error) {
	phase.Moves(ctx)
	for tried := false; ; tried = true {
		if ech := s.tls.ECHFor(s.host); ech != nil {
			tlsCfg = tlsCfg.Clone()
			tlsCfg.EncryptedClientHelloConfigList = ech
		}
		pc, peer, err := s.socketH3(ctx, at, b)
		if err != nil {
			return h3Connection{}, err
		}
		tr := &quic.Transport{Conn: answers(wire.Datagrams(ctx, pc), b)}
		conn, err := tr.DialEarly(ctx, peer, tlsCfg, qcfg)
		if err == nil {
			c := h3Connection{conn: conn, under: []io.Closer{tr, pc}, first: b.name}
			if h, ok := pc.(*udpway.Hopper); ok {
				c.ports = quicPorts{h, conn}
			}
			return c, nil
		}
		tr.Close()
		pc.Close()
		again, err := carrier.AgainWithECH(s.host, err)
		if again && tried {
			err = fmt.Errorf("%w: %w", carrier.ErrECHRejected, err)
		}
		if !again || tried {
			return h3Connection{}, fmt.Errorf("session xhttp: QUIC: %w", err)
		}
	}
}

// socketH3 opens what QUIC's packets to at go through: straight over the network a
// port of the device's, that is left for another before the network stops it, once it
// was learned that it does (udpway.Limits); through another stage, one socket.
func (s *XHTTP) socketH3(ctx context.Context, at transport.Address, b beginning) (net.PacketConn, net.Addr, error) {
	if s.direct {
		c := udpway.HopperConfig{Meter: wire.Of(ctx), Least: h3PortLeast}
		goesFirst(&c, s.first, b)
		if s.limits != nil {
			c.Limits = s.limits()
		}
		h, err := carrier.HopTo(ctx, s.names, at, c)
		if err != nil {
			return nil, nil, err
		}
		return h, h.Peer(), nil
	}
	pc, err := s.below.(transport.PacketDialer).DialPacket(ctx, at)
	if err != nil {
		return nil, nil, err
	}
	// QUIC needs an address for its peer; the socket has only the one.
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(at.Port())}
	return greeting(peerFixed{pc, peer}, s.first, b), peer, nil
}

// roundTripperH3 is one QUIC connection over UDP to the server, or the CDN,
// for the leg's requests. on is what it goes on over another port with, once it is
// made, the name of what went ahead of it, where that was written for the network, and
// where it was made to.
func (s *XHTTP) roundTripperH3() (rt http.RoundTripper, on func() (ports, string, cdnAt), closeRT func()) {
	var mu sync.Mutex
	var opened []io.Closer
	var last ports
	var first string
	var where cdnAt
	t := &http3.Transport{
		TLSClientConfig: s.h3,
		QUICConfig:      H3Config(),
		Dial: func(ctx context.Context, _ string, tlsCfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
			c, at, err := reachCDN(ctx, s.places, s.logger, func(ctx context.Context, at transport.Address) (h3Connection, error) {
				connect := func(ctx context.Context, b beginning) (h3Connection, error) {
					return s.connectH3(ctx, at, tlsCfg, qcfg, b)
				}
				if s.first == udpway.FirstOwn {
					return behindEach(ctx, func() (f transport.Firsts) {
						if s.firsts != nil {
							f = s.firsts()
						}
						f.To = at
						return f
					}, connect)
				}
				return connect(ctx, beginning{})
			}, func(c h3Connection) {
				c.conn.CloseWithError(0, "")
				for _, u := range c.under {
					u.Close()
				}
			})
			if err != nil {
				return nil, err
			}
			mu.Lock()
			opened, last, first, where = append(opened, c.under...), c.ports, c.first, at
			mu.Unlock()
			phase.Mark(ctx, phase.Handshake)
			return c.conn, nil
		},
	}
	on = func() (ports, string, cdnAt) { mu.Lock(); defer mu.Unlock(); return last, first, where }
	return t, on, func() {
		t.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range opened {
			c.Close()
		}
	}
}

// xhttpRequests are how one leg's requests go.
type xhttpRequests struct {
	http.RoundTripper
	h2    bool     // over HTTP/2 or HTTP/3, many at once on one connection
	under net.Conn // the connection of HTTP/2
	first net.Conn // that, or the first of HTTP/1.1's; nil, over HTTP/3
	close func()
	// ports, if set, is what goes on over another port of the device's, the name of
	// what went ahead, where that was written for the network, and at; and at is which of
	// the CDN's addresses they go to.
	ports func() (on ports, first string, at cdnAt)
	at    cdnAt
	// settled is called once the leg is up: the connection it began on is
	// waited for from then on as any is.
	settled func()
}

// requests makes what a leg's requests go over: the one HTTP/2 connection it
// opens, or HTTP/1.1 connections, the first of which is the one it opens; or one
// of QUIC's. shown is the name a decoy showed on the one opened, where one did.
func (s *XHTTP) requests(ctx context.Context) (rt *xhttpRequests, shown string, err error) {
	if s.http3 {
		rt, on, closeRT := s.roundTripperH3()
		return &xhttpRequests{RoundTripper: rt, h2: true, close: closeRT, ports: on, settled: func() {}}, "", nil
	}
	conn, where, err := reachCDN(ctx, s.places, s.logger, func(ctx context.Context, at transport.Address) (*xhttpConnection, error) {
		return s.connect(ctx, at, []string{"h2", "http/1.1"})
	}, func(c *xhttpConnection) { c.Close() })
	if err != nil {
		return nil, "", err
	}
	at, begun := conn.at, conn.Conn
	shown, until := shownOn(begun)
	begun.SetDeadline(until)
	settled := func() { begun.SetDeadline(time.Time{}) }
	if conn.proto == "h2" {
		cc, err := (&http2.Transport{ReadIdleTimeout: 30 * time.Second, PingTimeout: 15 * time.Second}).NewClientConn(begun)
		if err != nil {
			begun.Close()
			return nil, shown, fmt.Errorf("session xhttp: HTTP/2: %w", err)
		}
		return &xhttpRequests{RoundTripper: cc, h2: true, under: begun, first: begun, at: where, close: func() { cc.Close() }, settled: settled}, shown, nil
	}
	var first sync.Once
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		var c *xhttpConnection
		first.Do(func() { c, conn = conn, nil })
		if c != nil {
			return c.Conn, nil
		}
		c, err := s.connect(ctx, at, []string{"http/1.1"})
		if err != nil {
			return nil, err
		}
		return c.Conn, nil
	}
	t := &http.Transport{
		MaxIdleConnsPerHost: xhttpPosts + 1,
		IdleConnTimeout:     90 * time.Second,
	}
	if s.plain {
		t.DialContext = dial
	} else {
		t.DialTLSContext = dial
	}
	return &xhttpRequests{RoundTripper: t, first: begun, at: where, settled: settled, close: func() {
		first.Do(func() {})
		if conn != nil {
			conn.Close()
		}
		t.CloseIdleConnections()
	}}, shown, nil
}

func (s *XHTTP) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	return s.eachName(ctx, s.dialOnce)
}

// dialOnce opens a leg, and the session's own connection over it. shown is the
// name a decoy showed on its connection, where one did, whatever became of it.
func (s *XHTTP) dialOnce(ctx context.Context) (l *leg, shown string, err error) {
	for tries := 1; ; tries++ {
		l, shown, err = s.dialAt(ctx)
		if !refusesName(err) || tries >= refusedMost || ctx.Err() != nil {
			return l, shown, err
		}
	}
}

// dialAt is dialOnce at the address of a CDN's that is next: what came of that is noted for
// those after.
func (s *XHTTP) dialAt(ctx context.Context) (l *leg, shown string, err error) {
	rt, shown, err := s.requests(ctx)
	if err != nil {
		return nil, shown, err
	}
	at := func() cdnAt {
		if rt.ports != nil {
			_, _, at := rt.ports()
			return at
		}
		return rt.at
	}
	c, err := s.ask(ctx, rt)
	if err != nil {
		if status := (*statusError)(nil); ctx.Err() == nil && (!errors.As(err, &status) || refusesName(err)) {
			at().failed(refusesName(err))
		}
		return nil, shown, err
	}
	mode := s.mode
	if mode == "" && rt.h2 && !s.viaCDN {
		mode = XHTTPStreamUp
	}
	if !rt.h2 {
		mode = XHTTPPacketUp
	}
	go c.download()
	if mode == XHTTPStreamUp {
		if err := c.streamUp(); err != nil {
			c.close()
			return nil, shown, err
		}
	} else {
		go c.packetsUp()
	}
	if dl, ok := ctx.Deadline(); ok {
		c.conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { c.conn.SetDeadline(time.Now()) })
	secure, agreed, err := s.keys.secure(c.conn)
	stop()
	c.conn.SetDeadline(time.Time{})
	if err != nil {
		c.close()
		if err = handshakeError(ctx, err); ctx.Err() == nil && stopped(err) {
			at().failed(false)
		}
		return nil, shown, err
	}
	rt.settled()
	at().answered()
	l = &leg{conn: secure, raw: c.conn, under: rt.under, shown: shown, close: func() { c.close() }}
	if rt.first != nil {
		l.ticket, l.dear = resumed(rt.first), s.dear(rt.first)
	}
	if rt.h2 {
		// Over the connection that brings the session's answers too.
		l.news = c.news
	}
	if rt.ports != nil {
		on, first, _ := rt.ports()
		if on != nil {
			l.ports, l.ownPorts = on, true
		}
		l.shown = cmp.Or(l.shown, first)
	}
	return l.agreedOn(agreed), shown, nil
}

// ask begins a leg over rt: its long GET, answered. The GET comes first:
// the server keeps what comes up until it has it. The leg outlives ctx,
// which bounds the wait for the answer alone; its connections are noted in what
// ctx carries (phase, wire).
func (s *XHTTP) ask(ctx context.Context, rt *xhttpRequests) (*xhttpClient, error) {
	id := make([]byte, 16)
	rand.Read(id)
	c := &xhttpClient{
		s: s, rt: rt, base: s.scheme() + s.asked + s.path + "/" + hex.EncodeToString(id),
		conn: newXHTTPConn(nil, nil),
	}
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	c.conn.closeFn = c.close
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.base+padding(), nil)
	if err != nil {
		c.close()
		return nil, err
	}
	c.header(req)
	type answer struct {
		resp *http.Response
		err  error
	}
	answered := make(chan answer, 1)
	go func() {
		resp, err := rt.RoundTrip(req)
		answered <- answer{resp, err}
	}()
	var resp *http.Response
	select {
	case a := <-answered:
		resp, err = a.resp, a.err
	case <-ctx.Done():
		c.close()
		return nil, ctx.Err()
	}
	if err != nil {
		c.close()
		return nil, fmt.Errorf("session xhttp: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		c.close()
		return nil, &statusError{resp.StatusCode, fmt.Errorf("session xhttp: the server answered %s (is the path right?)", resp.Status)}
	}
	c.down = resp.Body
	return c, nil
}

// scheme is what the requests' addresses begin with.
func (s *XHTTP) scheme() string {
	if s.plain {
		return "http://"
	}
	return "https://"
}

// padding is a query of random length, so that requests are not all of
// one size.
func padding() string {
	return "?x=" + strings.Repeat("0", 16+mrand.IntN(240))
}

// xhttpClient is one leg's requests.
type xhttpClient struct {
	s    *XHTTP
	rt   *xhttpRequests
	base string
	conn *xhttpConn
	down io.ReadCloser
	once sync.Once
	// ctx ends when the leg does, and with it every request.
	ctx    context.Context
	cancel context.CancelFunc
	// posts are the POSTs under way, and how quickly they go; answered, when
	// one last was, in nanoseconds since the epoch.
	mu       sync.Mutex
	posts    flow
	answered atomic.Int64
}

// news is when the server last answered a POST: it has what that carried,
// though the session's own answer to it may not have come yet.
func (c *xhttpClient) news() time.Time {
	at := c.answered.Load()
	if at == 0 {
		return time.Time{}
	}
	return time.Unix(0, at)
}

// postSize is how much the next POST carries, at the most.
func (c *xhttpClient) postSize() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	least := xhttpLeastPost
	r, known := c.posts.rate()
	if !known {
		least = xhttpFirstPost
	}
	return min(max(int(r*xhttpPostFor.Seconds()), least), xhttpMaxPost)
}

// header has a request say what a browser's does. Without TLS it is there to be
// read.
func (c *xhttpClient) header(req *http.Request) {
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("User-Agent", cdnUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if c.s.plain {
		req.Header.Set("Accept-Encoding", "gzip, deflate") // the server packs none
		req.Header.Set("Connection", "keep-alive")
	}
	req.Host = c.s.asked
}

func (c *xhttpClient) close() error { return c.closeWith(net.ErrClosed) }

// closeWith ends the leg: what waits on it ends with why.
func (c *xhttpClient) closeWith(why error) error {
	c.once.Do(func() {
		c.cancel()
		c.conn.in.closeWith(why)
		c.conn.out.closeWith(why)
		if c.down != nil {
			c.down.Close()
		}
		c.rt.close()
	})
	return nil
}

// download gives what the long GET brings to the conn's reader.
func (c *xhttpClient) download() {
	buf := make([]byte, 32<<10)
	for {
		n, err := c.down.Read(buf)
		if n > 0 {
			if werr := c.conn.in.write(buf[:n]); werr != nil {
				c.close()
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = io.EOF
			}
			c.conn.in.closeWith(err)
			c.close()
			return
		}
	}
}

// packetsUp sends what is written in POSTs, each with its place.
func (c *xhttpClient) packetsUp() {
	var (
		seq    uint64
		failed sync.Once
		under  atomic.Int32
	)
	most := int32(xhttpPosts)
	if c.rt.h2 {
		most = xhttpPostsFull
	}
	// What waits goes, together, once there are fewer than xhttpPosts under way;
	// what fills one goes at once, for those under way may have been small, and a
	// quick line would be idle behind them.
	goes := func(waiting int) bool {
		n := under.Load()
		return waiting > 0 && n < xhttpPosts || n < most && waiting >= c.postSize()
	}
	for {
		if err := c.conn.out.wait(goes); err != nil {
			return
		}
		chunk, err := c.conn.out.take(c.postSize())
		if err != nil {
			return
		}
		n, more := seq, c.conn.out.waiting() > 0
		seq++
		under.Add(1)
		c.mu.Lock()
		as := c.posts.give(len(chunk), more, time.Now())
		c.mu.Unlock()
		go func() {
			defer func() {
				under.Add(-1)
				c.conn.out.wake()
			}()
			if err := c.post(c.base+"/"+strconv.FormatUint(n, 10), chunk); err != nil {
				failed.Do(func() {
					c.s.logger.Debug("a POST failed; the leg ends", "err", err)
					c.closeWith(err)
				})
				return
			}
			now := time.Now()
			c.answered.Store(now.UnixNano())
			c.mu.Lock()
			c.posts.comes(len(chunk), as, now, now)
			c.mu.Unlock()
		}()
	}
}

func (c *xhttpClient) post(url string, body []byte) error {
	ctx, cancel := context.WithTimeout(c.ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+padding(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	c.header(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.rt.RoundTrip(req)
	if err != nil {
		return err
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the server answered %s", resp.Status)
	}
	return nil
}

// streamUp sends what is written in the body of one POST.
func (c *xhttpClient) streamUp() error {
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(c.ctx, http.MethodPost, c.base+padding(), pr)
	if err != nil {
		return err
	}
	c.header(req)
	req.Header.Set("Content-Type", "application/octet-stream")
	context.AfterFunc(c.ctx, func() { pw.CloseWithError(net.ErrClosed) })
	go func() {
		for {
			chunk, err := c.conn.out.take(xhttpMaxPost)
			if err != nil {
				pw.CloseWithError(err)
				return
			}
			if _, err := pw.Write(chunk); err != nil {
				c.close()
				return
			}
		}
	}()
	go func() {
		why := net.ErrClosed
		if resp, err := c.rt.RoundTrip(req); err != nil {
			why = err
		} else {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		c.closeWith(why)
	}()
	return nil
}

// xhttpConn is a connection made of what comes in (in) and what goes out
// (out), each a buffer the requests fill and drain.
type xhttpConn struct {
	in, out       *halfPipe
	closeFn       func() error
	local, remote net.Addr
}

func newXHTTPConn(local, remote net.Addr) *xhttpConn {
	if local == nil {
		local = &net.TCPAddr{}
	}
	if remote == nil {
		remote = &net.TCPAddr{}
	}
	return &xhttpConn{in: newHalfPipe(xhttpBuffer), out: newHalfPipe(xhttpBuffer), local: local, remote: remote}
}

// NewXHTTPConn returns the server's end of an XHTTP session: what Deliver
// is given is read from it, what is written to it is Taken.
func NewXHTTPConn(local, remote net.Addr, closeFn func() error) *XHTTPConn {
	c := newXHTTPConn(local, remote)
	c.closeFn = closeFn
	return &XHTTPConn{c}
}

// XHTTPConn is the server's end of an XHTTP session.
type XHTTPConn struct{ *xhttpConn }

// Deliver gives the session bytes that came up, in order.
func (c *XHTTPConn) Deliver(b []byte) error { return c.in.write(b) }

// EndUp tells the session nothing more comes up.
func (c *XHTTPConn) EndUp(err error) { c.in.closeWith(err) }

// Take waits for bytes to send down, at most max.
func (c *XHTTPConn) Take(max int) ([]byte, error) { return c.out.take(max) }

func (c *xhttpConn) Read(b []byte) (int, error)  { return c.in.read(b) }
func (c *xhttpConn) Write(b []byte) (int, error) { return c.out.writeAll(b) }
func (c *xhttpConn) Close() error {
	c.in.closeWith(net.ErrClosed)
	c.out.closeWith(net.ErrClosed)
	if c.closeFn != nil {
		return c.closeFn()
	}
	return nil
}
func (c *xhttpConn) LocalAddr() net.Addr  { return c.local }
func (c *xhttpConn) RemoteAddr() net.Addr { return c.remote }
func (c *xhttpConn) SetDeadline(t time.Time) error {
	c.in.setDeadline(t)
	c.out.setDeadline(t)
	return nil
}
func (c *xhttpConn) SetReadDeadline(t time.Time) error  { c.in.setDeadline(t); return nil }
func (c *xhttpConn) SetWriteDeadline(t time.Time) error { c.out.setDeadline(t); return nil }

// errDeadline is what a read or write past its deadline fails with.
var errDeadline = fmt.Errorf("session xhttp: %w", errTimeout{})

type errTimeout struct{}

func (errTimeout) Error() string   { return "i/o timeout" }
func (errTimeout) Timeout() bool   { return true }
func (errTimeout) Temporary() bool { return true }

// Is has it be the error of any deadline that passed.
func (errTimeout) Is(err error) bool { return err == os.ErrDeadlineExceeded }

// halfPipe is a bounded buffer of bytes between a writer and a reader,
// with deadlines.
type halfPipe struct {
	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	max      int
	err      error // once set, nothing more is written; reads end with it once the bytes are read
	deadline time.Time
	timer    *time.Timer
}

func newHalfPipe(max int) *halfPipe {
	p := &halfPipe{max: max}
	p.cond = sync.NewCond(&p.mu)
	return p
}

func (p *halfPipe) expired() bool {
	return !p.deadline.IsZero() && !time.Now().Before(p.deadline)
}

func (p *halfPipe) setDeadline(t time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deadline = t
	if p.timer != nil {
		p.timer.Stop()
		p.timer = nil
	}
	if !t.IsZero() {
		p.timer = time.AfterFunc(time.Until(t), func() {
			p.mu.Lock()
			p.cond.Broadcast()
			p.mu.Unlock()
		})
	}
	p.cond.Broadcast()
}

// write adds b, waiting while the buffer is full.
func (p *halfPipe) write(b []byte) error {
	_, err := p.writeAll(b)
	return err
}

func (p *halfPipe) writeAll(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for n < len(b) {
		for p.err == nil && len(p.buf) >= p.max && !p.expired() {
			p.cond.Wait()
		}
		switch {
		case p.err != nil:
			return n, p.err
		case p.expired():
			return n, errDeadline
		}
		m := min(len(b)-n, p.max-len(p.buf))
		p.buf = append(p.buf, b[n:n+m]...)
		n += m
		p.cond.Broadcast()
	}
	return n, nil
}

func (p *halfPipe) read(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && p.err == nil && !p.expired() {
		p.cond.Wait()
	}
	if len(p.buf) == 0 {
		if p.err != nil {
			return 0, p.err
		}
		return 0, errDeadline
	}
	n := copy(b, p.buf)
	p.buf = p.buf[n:]
	if len(p.buf) == 0 {
		p.buf = nil
	}
	p.cond.Broadcast()
	return n, nil
}

// wait waits until so many bytes wait to be taken as ok says will do, asked
// again whenever that changes, and on wake.
func (p *halfPipe) wait(ok func(waiting int) bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for !ok(len(p.buf)) && p.err == nil {
		p.cond.Wait()
	}
	if len(p.buf) == 0 {
		return p.err
	}
	return nil
}

// wake has what waits asked again whether it may go on.
func (p *halfPipe) wake() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cond.Broadcast()
}

// waiting is how many bytes there are to take.
func (p *halfPipe) waiting() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.buf)
}

// take waits for bytes and returns at most max of them, without regard to
// the deadline: it is how the requests drain what was written.
func (p *halfPipe) take(max int) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for len(p.buf) == 0 && p.err == nil {
		p.cond.Wait()
	}
	if len(p.buf) == 0 {
		return nil, p.err
	}
	n := min(max, len(p.buf))
	out := append([]byte(nil), p.buf[:n]...)
	p.buf = p.buf[n:]
	if len(p.buf) == 0 {
		p.buf = nil
	}
	p.cond.Broadcast()
	return out, nil
}

func (p *halfPipe) closeWith(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err == nil {
		p.err = err
	}
	p.cond.Broadcast()
}
