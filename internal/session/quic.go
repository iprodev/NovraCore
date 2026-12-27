// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	ap "github.com/apernet/quic-go"
	"github.com/quic-go/quic-go"

	"github.com/iprodev/novracore/internal/bbrtry"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
	"github.com/iprodev/novracore/internal/wire"
)

// QUICName is the name of the session over QUIC in profiles.
const QUICName = "quic"

// QUICSpec registers the session over QUIC: UDP to the server, QUIC as
// HTTP/3 is reached (or its packets scrambled, so as not to look like
// QUIC), moving between the server's ports if it has several, and the
// session in one QUIC stream.
var QUICSpec = transport.Spec{
	Kind:     transport.KindSession,
	Name:     QUICName,
	Requires: transport.CapDatagram,
	Provides: transport.CapTunnel,
	New:      newQUIC,
}

const (
	// hopEvery is how often a client moves to another of the server's
	// ports unless the link says.
	hopEvery = 30 * time.Second
	// quicIdle ends a QUIC connection that has heard nothing this long;
	// quicKeepAlive keeps it from being quiet that long.
	quicIdle      = 45 * time.Second
	quicKeepAlive = 10 * time.Second
)

type quicOptions struct {
	// Server is where to connect, as host:port.
	Server string `json:"server"`
	// Ports, as "first-last", are more of the server's ports to move
	// between, besides Server's.
	Ports string `json:"ports"`
	// HopEvery is how often, in seconds, to move to another port; 30
	// unless given.
	HopEvery int `json:"hop_every"`
	// Name is the name the handshake asks for.
	Name string `json:"name"`
	// Pins are the keys the server's certificate may have, as for tls.
	Pins []string `json:"pins"`
	// Obfs is the password packets are scrambled with; none if empty.
	Obfs string `json:"obfs"`
	// First is what is sent to each of the server's ports before QUIC's
	// first packet there, for a filter that tells a flow by its first
	// packets to take it for another kind: udpway.FirstSTUN,
	// udpway.FirstDNS, or udpway.FirstOwn, what was written for the network the
	// device is on (transport.Env.Firsts); nothing if empty.
	First     string `json:"first"`
	ServerKey string `json:"server_key"`
	UserKey   string `json:"user_key"`
}

// QUIC is the client side of the session over QUIC.
type QUIC struct {
	tunnel
	names     *names.Resolver
	limits    func() *udpway.Limits // transport.Env.PortLimits
	firsts    func() transport.Firsts
	below     transport.Stage
	server    transport.Address
	ports     []uint16
	every     time.Duration
	first     string
	tls       *tls.Config
	obfs      string
	keys      keys
	untrusted *error
	logger    *slog.Logger
}

func newQUIC(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	if _, ok := below.(transport.PacketDialer); !ok || !below.Capabilities().Has(transport.CapDatagram) {
		return nil, fmt.Errorf("session: stage below (%T) carries no datagrams", below)
	}
	var opts quicOptions
	if err := transport.DecodeOptions(raw, &opts); err != nil {
		return nil, err
	}
	server, err := transport.ParseAddress(opts.Server)
	if err != nil {
		return nil, fmt.Errorf("%w: session quic: server: %v", transport.ErrBadOptions, err)
	}
	ports := []uint16{server.Port()}
	if opts.Ports != "" {
		first, last, err := parseRange(opts.Ports)
		if err != nil {
			return nil, fmt.Errorf("%w: session quic: ports: %v", transport.ErrBadOptions, err)
		}
		for p := int(first); p <= int(last); p++ {
			if uint16(p) != server.Port() {
				ports = append(ports, uint16(p))
			}
		}
	}
	if !udpway.ValidFirst(opts.First) {
		return nil, fmt.Errorf("%w: session quic: first: %q is not %s, %s or %s", transport.ErrBadOptions, opts.First, udpway.FirstSTUN, udpway.FirstDNS, udpway.FirstOwn)
	}
	every := hopEvery
	if opts.HopEvery > 0 {
		every = time.Duration(opts.HopEvery) * time.Second
	}
	name := opts.Name
	if _, isIP := server.IP(); name == "" && !isIP {
		name = server.Host()
	}
	pins := make([][32]byte, len(opts.Pins))
	for i, p := range opts.Pins {
		b, err := hex.DecodeString(strings.TrimSpace(p))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("%w: session quic: pins: %q is not 64 hexadecimal digits", transport.ErrBadOptions, p)
		}
		copy(pins[i][:], b)
	}
	if name == "" && len(pins) == 0 {
		// Checked against the address, with no name sent (an IP
		// certificate).
		name = server.Host()
	}
	ks, err := parseKeys(opts.ServerKey, opts.UserKey)
	if err != nil {
		return nil, err
	}
	untrusted := new(error)
	cfg := &tls.Config{ServerName: name, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}
	if len(pins) > 0 {
		// The server's own certificate: its key is checked, not who
		// signed it.
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) > 0 {
				pin := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
				for _, p := range pins {
					if p == pin {
						return nil
					}
				}
			}
			*untrusted = errors.New("session quic: the server's certificate is not the one the link names")
			return *untrusted
		}
	}
	logger := env.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &QUIC{names: env.Names, limits: env.PortLimits, firsts: env.Firsts,
		below: below, server: server, ports: ports, every: every, first: opts.First, tls: cfg, obfs: opts.Obfs, keys: ks,
		untrusted: untrusted, logger: logger.With("component", QUICName),
	}
	s.tunnel.setup(s.dial, env, s.keys, s.logger)
	return s, nil
}

// parseRange reads "first-last", or one port.
func parseRange(s string) (first, last uint16, err error) {
	a, b, ranged := strings.Cut(s, "-")
	if !ranged {
		b = a
	}
	x, errA := strconv.ParseUint(strings.TrimSpace(a), 10, 16)
	y, errB := strconv.ParseUint(strings.TrimSpace(b), 10, 16)
	if errA != nil || errB != nil || x == 0 || x > y || y-x >= 1000 {
		return 0, 0, fmt.Errorf("%q is not a range of at most 1000 ports", s)
	}
	return uint16(x), uint16(y), nil
}

func (s *QUIC) Name() string                       { return QUICName }
func (s *QUIC) Capabilities() transport.Capability { return transport.CapTunnel }

// socket opens what QUIC's packets go through: straight over the network,
// the server's ports, one after another; through another stage, a socket to
// the one port. b is what goes first, where that was written for the network.
func (s *QUIC) socket(ctx context.Context, b beginning) (net.PacketConn, net.Addr, error) {
	if s.below.Name() == carrier.DirectName {
		h, err := s.hopper(ctx, b)
		if err != nil {
			return nil, nil, err
		}
		return h, h.Peer(), nil
	}
	pc, err := s.below.(transport.PacketDialer).DialPacket(ctx, s.server)
	if err != nil {
		return nil, nil, err
	}
	// QUIC needs an address for its peer; the socket has only the one.
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: int(s.server.Port())}
	return greeting(peerFixed{pc, peer}, s.first, b), peer, nil
}

// hopper is the client's end of the server's ports.
func (s *QUIC) hopper(ctx context.Context, b beginning) (*udpway.Hopper, error) {
	c := udpway.HopperConfig{Ports: s.ports, Meter: wire.Of(ctx)}
	goesFirst(&c, s.first, b)
	if s.limits != nil {
		c.Limits = s.limits()
	}
	if len(s.ports) == 1 {
		return oneHopper(ctx, s.names, s.server, c)
	}
	later := context.WithoutCancel(ctx) // sockets opened once the way is up
	ip, err := s.resolve(ctx)
	if err != nil {
		return nil, err
	}
	network := "udp4"
	if ip.Is6() {
		network = "udp6"
	}
	c.Addr, c.Every = ip, s.every
	c.Open = func() (*net.UDPConn, error) { return sockmark.ListenUDP(later, network) }
	return udpway.NewHopper(c)
}

// oneHopper is the client's end of a server at one port. Its sockets are connected to
// it, so that the system says at once where nothing listens there, and one is left for
// another only where the network stops it.
func oneHopper(ctx context.Context, n *names.Resolver, server transport.Address, c udpway.HopperConfig) (*udpway.Hopper, error) {
	conn, err := n.Dial(ctx, sockmark.Dialer(), "udp", server.String())
	if err != nil {
		return nil, err
	}
	first, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("%T is no UDP socket", conn)
	}
	at := first.RemoteAddr().(*net.UDPAddr).AddrPort()
	later := context.WithoutCancel(ctx) // sockets opened once the way is up
	c.Addr, c.Ports = at.Addr(), []uint16{at.Port()}
	c.Open = func() (*net.UDPConn, error) {
		if conn := first; conn != nil {
			first = nil
			return conn, nil
		}
		return sockmark.DialUDP(later, at)
	}
	return udpway.NewHopper(c)
}

func (s *QUIC) resolve(ctx context.Context) (netip.Addr, error) {
	if ip, ok := s.server.IP(); ok {
		return ip, nil
	}
	ips, err := s.names.Lookup(ctx, s.server.Host())
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return ip.Unmap(), nil
		}
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("session quic: %s has no address", s.server.Host())
	}
	return ips[0], nil
}

// quicConfig is how both ends set QUIC up: windows wide enough for a fast
// path far away, kept alive.
func quicConfig(obfs bool) *quic.Config {
	cfg := &quic.Config{
		KeepAlivePeriod:                quicKeepAlive,
		MaxIdleTimeout:                 quicIdle,
		HandshakeIdleTimeout:           10 * time.Second,
		InitialStreamReceiveWindow:     4 << 20,
		MaxStreamReceiveWindow:         16 << 20,
		InitialConnectionReceiveWindow: 8 << 20,
		MaxConnectionReceiveWindow:     32 << 20,
	}
	if obfs {
		cfg.InitialPacketSize = 1252 // and the scrambling's nonce
	}
	return cfg
}

// QUICConfig is quicConfig for the server.
func QUICConfig(obfs bool) *quic.Config { return quicConfig(obfs) }

func (s *QUIC) dial(ctx context.Context) (*leg, error) {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	if s.first == udpway.FirstOwn {
		return behindEach(ctx, s.firsts, s.dialBehind)
	}
	return s.dialBehind(ctx, beginning{})
}

// dialBehind makes a connection, b ahead of it where that was written for the network, and
// opens the session's own on it.
func (s *QUIC) dialBehind(ctx context.Context, b beginning) (*leg, error) {
	pc, peer, err := s.socket(ctx, b)
	if err != nil {
		return nil, err
	}
	hopper, _ := pc.(*udpway.Hopper)
	pc = wire.Datagrams(ctx, pc)
	if s.obfs != "" {
		pc = udpway.Scramble(pc, s.obfs)
	}
	pc = answers(pc, b)
	tr := &ap.Transport{Conn: pc}
	conn, err := tr.Dial(ctx, peer, s.tls, APConfig(s.obfs != ""))
	if err != nil {
		tr.Close()
		pc.Close()
		if *s.untrusted != nil {
			return nil, *s.untrusted
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("session quic: %w", err)
	}
	phase.Mark(ctx, phase.Handshake)
	bbrtry.Use(conn)
	closeAll := func() {
		conn.CloseWithError(0, "")
		tr.Close()
		pc.Close()
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("session quic: %w", err)
	}
	sc := APStream(conn, stream)
	if dl, ok := ctx.Deadline(); ok {
		sc.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { sc.SetDeadline(time.Now()) })
	secure, agreed, err := s.keys.secure(sc)
	stop()
	sc.SetDeadline(time.Time{})
	if err != nil {
		closeAll()
		return nil, handshakeError(ctx, err)
	}
	l := &leg{conn: secure, raw: sc, shown: b.name, close: func() {
		sc.Close()
		closeAll()
	}}
	if hopper != nil {
		l.ports = apPorts{hopper, conn}
	}
	return l.agreedOn(agreed), nil
}

// quicPorts are the server's ports a QUIC connection can go on over (ports).
type quicPorts struct {
	*udpway.Hopper
	conn *quic.Conn
}

// RTT is how soon the far end answers QUIC's packets.
func (p quicPorts) RTT() time.Duration { return p.conn.ConnectionStats().SmoothedRTT }

// peerFixed reports every packet as from the one peer.
type peerFixed struct {
	net.PacketConn
	peer net.Addr
}

func (p peerFixed) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	return n, p.peer, err
}

func (p peerFixed) WriteTo(b []byte, _ net.Addr) (int, error) { return p.PacketConn.WriteTo(b, nil) }

func (p peerFixed) LocalAddr() net.Addr { return &net.UDPAddr{} }

func (p peerFixed) SetReadBuffer(n int) error {
	if c, ok := p.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		c.SetReadBuffer(n)
	}
	return nil
}

func (p peerFixed) SetWriteBuffer(n int) error {
	if c, ok := p.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		c.SetWriteBuffer(n)
	}
	return nil
}

// APConfig, APStream and apPorts are quicConfig, QUICStream and quicPorts for the changed
// quic-go: measuring only.
func APConfig(obfs bool) *ap.Config {
	c := quicConfig(obfs)
	return &ap.Config{KeepAlivePeriod: c.KeepAlivePeriod, MaxIdleTimeout: c.MaxIdleTimeout, HandshakeIdleTimeout: c.HandshakeIdleTimeout,
		InitialStreamReceiveWindow: c.InitialStreamReceiveWindow, MaxStreamReceiveWindow: c.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: c.InitialConnectionReceiveWindow, MaxConnectionReceiveWindow: c.MaxConnectionReceiveWindow, InitialPacketSize: c.InitialPacketSize}
}

func APStream(conn *ap.Conn, s *ap.Stream) net.Conn { return apStream{s, conn} }

type apStream struct {
	*ap.Stream
	conn *ap.Conn
}

func (s apStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s apStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }
func (s apStream) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}

type apPorts struct {
	*udpway.Hopper
	conn *ap.Conn
}

func (p apPorts) RTT() time.Duration { return p.conn.ConnectionStats().SmoothedRTT }

// quicStream is a QUIC stream as a connection.
type quicStream struct {
	*quic.Stream
	conn *quic.Conn
}

// QUICStream makes a stream of conn a net.Conn.
func QUICStream(conn *quic.Conn, s *quic.Stream) net.Conn { return quicStream{s, conn} }

func (s quicStream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s quicStream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Close ends both directions.
func (s quicStream) Close() error {
	s.Stream.CancelRead(0)
	return s.Stream.Close()
}
