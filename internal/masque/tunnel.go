// SPDX-License-Identifier: AGPL-3.0-or-later

// Package masque opens the tunnel Cloudflare WARP calls MASQUE: IP packets
// as HTTP datagrams beside one HTTP/3 request, over QUIC. It is close to
// CONNECT-IP (RFC 9484) without being it, and this package speaks it the
// way WARP's endpoints are known to take it. docs/protocols/warp.md has
// what is known, and where it comes from.
package masque

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/phase"
	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/quicgo/quicvarint"
)

const (
	// ServerName is the name WARP's client asks for in the handshake.
	ServerName = "consumer-masque.cloudflareclient.com"
	// The request that opens a tunnel.
	protocol  = "cf-connect-ip"
	authority = "cloudflareaccess.com"

	// MTU is the size of the largest IP packet a tunnel carries: the
	// smallest IPv6 allows, and the one WARP uses.
	MTU = 1280
	// packetSize is the size of the largest QUIC packet sent. A packet of
	// MTU bytes travels with two bytes in front of it in a datagram, and
	// QUIC puts up to 44 more around that. Nothing below this package
	// says how large a packet the path takes, so the size is fixed rather
	// than found out.
	packetSize = 1350
	// connectionIDLength is the length of the connection IDs this end
	// picks. WARP's endpoints have been seen to close connections whose
	// client uses none.
	connectionIDLength = 20

	keepAlive     = 20 * time.Second
	idleTimeout   = 2 * time.Minute
	handshakeIdle = 10 * time.Second

	// contextIP is the context ID of the datagrams that are IP packets.
	contextIP = 0
	// errNoError is the code HTTP/3 closes a connection with when nothing
	// went wrong (RFC 9114, 8.1).
	errNoError = 0x100

	// QUIC reports a TLS alert as an error code, the alert above this.
	alertBase = 0x100
)

// deniedAlerts are the TLS alerts that turn down the certificate a client
// presents, by number and by the name Go's TLS gives them. An endpoint that
// does not know the key in the device's certificate is said to end the
// handshake with access_denied; the others are taken to mean the same, for
// there is nothing else in the certificate to object to.
var deniedAlerts = map[uint8]string{
	42:  "bad certificate",
	43:  "unsupported certificate",
	44:  "revoked certificate",
	45:  "expired certificate",
	46:  "unknown certificate",
	48:  "unknown certificate authority",
	49:  "access denied",
	116: "certificate required",
}

var (
	// ErrUntrusted is returned when the endpoint presents a key that is
	// not one of the pinned ones.
	ErrUntrusted = errors.New("the endpoint's key is not one of the pinned keys")
	// ErrDenied is returned when the endpoint does not know the device.
	ErrDenied = errors.New("the endpoint does not know this device's key")
	// errEnded is why a tunnel is lost when the endpoint ends the request
	// it travels beside.
	errEnded = errors.New("the endpoint ended the tunnel")
	// errClosed is why a tunnel is lost once Close was called.
	errClosed = errors.New("tunnel closed")
)

// StatusError is the endpoint's answer to the request for a tunnel when it
// is not a tunnel.
type StatusError int

func (e StatusError) Error() string {
	return "the endpoint refused the tunnel: HTTP " + strconv.Itoa(int(e))
}

// Pin is the SHA-256 of a key's SubjectPublicKeyInfo.
type Pin [sha256.Size]byte

// PinOf returns the pin of a public key.
func PinOf(key any) (Pin, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return Pin{}, err
	}
	return sha256.Sum256(der), nil
}

// Config is what a tunnel is opened with.
type Config struct {
	// Key is the device's key. The endpoint knows the device by it.
	Key *ecdsa.PrivateKey
	// ServerName is the name asked for in the handshake, ServerName if
	// empty.
	ServerName string
	// NoServerName asks for no name at all: the handshake has no server
	// name in it for a censor to read. The endpoint is known by its key.
	NoServerName bool
	// ECH, if set, is an ECHConfigList: the handshake is made with
	// Encrypted ClientHello, the name inside, the configuration's public
	// name outside. Whether WARP's endpoints take it is not known.
	ECH []byte
	// Pins are the keys the endpoint may present. Its certificate is
	// signed by no authority; the key is all there is to check.
	Pins []Pin
	// Assigned, if set, is called with the addresses the endpoint
	// assigns, should it assign any.
	Assigned func([]netip.Prefix)
	// Logger receives what is worth knowing about the endpoint.
	Logger *slog.Logger
}

// Tunnel is an open tunnel. Its methods may be called from any goroutine.
type Tunnel struct {
	conn *quic.Conn
	tr   *quic.Transport
	link net.PacketConn
	// A packet travels in a datagram behind a quarter of the ID of the
	// request's stream and the context ID; prefix is the two as sent.
	quarter uint64
	prefix  []byte
	log     *slog.Logger

	once  sync.Once
	cause error // why the tunnel was lost; set once, before conn is closed
	done  chan struct{}
}

// quicLink presents a datagram socket that has one peer to QUIC, which
// wants every packet to come from the address it dialled.
type quicLink struct {
	net.PacketConn
	peer net.Addr
	// answered is called with each packet that comes.
	answered func()
}

func (l quicLink) ReadFrom(p []byte) (int, net.Addr, error) {
	n, _, err := l.PacketConn.ReadFrom(p)
	if err == nil {
		l.answered()
	}
	return n, l.peer, err
}

func (l quicLink) LocalAddr() net.Addr { return &net.UDPAddr{} }

// SetReadBuffer and SetWriteBuffer are what QUIC asks of a UDP socket. The
// socket is the business of whatever made it; where it can be asked, it
// is, and its answer does not matter.
func (l quicLink) SetReadBuffer(n int) error {
	if c, ok := l.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		c.SetReadBuffer(n)
	}
	return nil
}

func (l quicLink) SetWriteBuffer(n int) error {
	if c, ok := l.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		c.SetWriteBuffer(n)
	}
	return nil
}

// certificate makes the certificate the device presents: signed by its own
// key, with nothing in it but that key.
func certificate(key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(0),
		// The clocks of the two ends need not agree to the minute.
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// serverName is the name asked for in the handshake; "" for none.
func (cfg Config) serverName() string {
	switch {
	case cfg.NoServerName:
		return ""
	case cfg.ServerName == "":
		return ServerName
	}
	return cfg.ServerName
}

// device is the certificate that says which device this is, and check what the
// endpoint's are looked at with: no authority signs them, and the name asked for
// need not be in them; its key is one of the pins, or is not. untrusted is where
// the reason is kept when it is this end that refuses the endpoint: the handshake
// reports an alert, not the reason.
func (cfg Config) device() (cert *tls.Certificate, check func([]*x509.Certificate) error, untrusted *error, err error) {
	if cfg.Key == nil || cfg.Key.Curve != elliptic.P256() {
		return nil, nil, nil, errors.New("masque: the device's key must be an ECDSA P-256 key")
	}
	if cert, err = certificate(cfg.Key); err != nil {
		return nil, nil, nil, err
	}
	untrusted = new(error)
	return cert, func(peer []*x509.Certificate) error {
		if len(peer) == 0 {
			*untrusted = fmt.Errorf("%w: it presented no certificate", ErrUntrusted)
			return *untrusted
		}
		pin := Pin(sha256.Sum256(peer[0].RawSubjectPublicKeyInfo))
		if slices.Contains(cfg.Pins, pin) {
			return nil
		}
		*untrusted = fmt.Errorf("%w (it presented %x)", ErrUntrusted, pin[:])
		return *untrusted
	}, untrusted, nil
}

// quicTLS returns what the handshake with an endpoint is made with over QUIC, and
// where the reason is kept when it is this end that refuses the endpoint.
func quicTLS(cfg Config) (*tls.Config, *error, error) {
	cert, check, untrusted, err := cfg.device()
	if err != nil {
		return nil, nil, err
	}
	return &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: cfg.ECH,
		ServerName:                     cfg.serverName(),
		NextProtos:                     []string{"h3"},
		// The certificate is presented whatever the endpoint says it
		// accepts: it has no issuer for the endpoint to name.
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert, nil },
		InsecureSkipVerify:   true, // the key is looked at instead
		VerifyConnection:     func(state tls.ConnectionState) error { return check(state.PeerCertificates) },
	}, untrusted, nil
}

// Open opens a tunnel to the endpoint at the other end of link, a datagram
// socket whose one peer it is. The tunnel owns link from here on, and
// closes it, also when Open fails.
func Open(ctx context.Context, link net.PacketConn, cfg Config) (*Tunnel, error) {
	t, err := open(ctx, link, cfg)
	if err != nil {
		link.Close()
	}
	return t, err
}

func open(ctx context.Context, link net.PacketConn, cfg Config) (*Tunnel, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	tlsConfig, untrusted, err := quicTLS(cfg)
	if err != nil {
		return nil, err
	}

	// QUIC needs an address for its peer; the socket has only the one.
	peer := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
	answered := sync.OnceFunc(func() { phase.Mark(ctx, phase.Answer) })
	tr := &quic.Transport{Conn: quicLink{link, peer, answered}, ConnectionIDLength: connectionIDLength}
	conn, err := tr.Dial(ctx, peer, tlsConfig, &quic.Config{
		EnableDatagrams:         true,
		KeepAlivePeriod:         keepAlive,
		MaxIdleTimeout:          idleTimeout,
		HandshakeIdleTimeout:    handshakeIdle,
		InitialPacketSize:       packetSize,
		DisablePathMTUDiscovery: true,
	})
	if err != nil {
		tr.Close()
		if *untrusted != nil {
			return nil, *untrusted
		}
		return nil, handshakeError(err)
	}
	phase.Mark(ctx, phase.Handshake)
	t := &Tunnel{conn: conn, tr: tr, link: link, log: log, done: make(chan struct{})}
	if err := t.request(ctx, cfg); err != nil {
		// Whatever ended it first is the reason: ctx, if it was that.
		t.lose(err)
		return nil, handshakeError(t.cause)
	}
	return t, nil
}

// deniedWhy is what may be behind an endpoint that does not know a device.
const deniedWhy = "the device may be on WireGuard, or have been registered again since"

// handshakeError says what an error from the endpoint means, where that is
// known.
func handshakeError(err error) error {
	var te *quic.TransportError
	if errors.As(err, &te) && te.Remote && te.ErrorCode >= alertBase && te.ErrorCode < alertBase+0x100 {
		if _, denied := deniedAlerts[uint8(te.ErrorCode-alertBase)]; denied {
			return fmt.Errorf("%w: %s (%v)", ErrDenied, deniedWhy, err)
		}
	}
	var idle *quic.IdleTimeoutError
	var handshake *quic.HandshakeTimeoutError
	if errors.As(err, &idle) || errors.As(err, &handshake) {
		return fmt.Errorf("the endpoint did not answer: %w", err)
	}
	return err
}

// Transient reports whether an attempt to open a tunnel over HTTP/3 failed
// in a way that says nothing about the next one: the endpoint closed the
// connection or the request for a reason of its own. WARP's endpoints have
// been seen to do that now and then to attempts that are in order.
func Transient(err error) bool {
	var transport *quic.TransportError
	if errors.As(err, &transport) {
		// Codes from 0x100 on are TLS alerts, which are verdicts.
		return transport.Remote && transport.ErrorCode < alertBase
	}
	var application *quic.ApplicationError
	if errors.As(err, &application) {
		return application.Remote
	}
	var stream *quic.StreamError
	if errors.As(err, &stream) {
		return stream.Remote
	}
	return false
}

// TransientH2 is Transient for a tunnel over HTTP/2. There the stream
// under the tunnel may also just end, and whether the endpoint ended it or
// something on the way cannot be told.
func TransientH2(err error) bool {
	return h2FromEndpoint(err) || h2Cut(err)
}

// Elsewhere reports whether an attempt to open a tunnel over HTTP/2 came to a
// machine that is no endpoint of WARP's, there being such at the same addresses:
// one that presents another key, or answers that the request is bad.
func Elsewhere(err error) bool {
	return errors.Is(err, ErrUntrusted) || errors.Is(err, StatusError(http.StatusBadRequest))
}

// FromEndpoint reports whether an attempt to open a tunnel, over either
// HTTP, failed on something the endpoint itself said that is neither a
// tunnel nor one of the verdicts that have errors of their own: a
// connection or a request it closed. A stream that just ended is not that.
func FromEndpoint(err error) bool {
	return Transient(err) || h2FromEndpoint(err)
}

// request sets up HTTP/3 on the connection and asks for the tunnel.
func (t *Tunnel) request(ctx context.Context, cfg Config) error {
	if !t.conn.ConnectionState().SupportsDatagrams.Remote {
		return errors.New("the endpoint takes no QUIC datagrams")
	}
	control, err := t.conn.OpenUniStream()
	if err != nil {
		return err
	}
	// The control stream stays open for as long as the connection.
	if _, err := control.Write(appendPreface(nil)); err != nil {
		return err
	}
	go t.incoming()

	stream, err := t.conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok {
		stream.SetDeadline(deadline)
	}
	// Should ctx end without a deadline, the connection goes with it.
	stop := context.AfterFunc(ctx, func() { t.lose(context.Cause(ctx)) })
	defer stop()
	if _, err := stream.Write(appendRequest(nil)); err != nil {
		return err
	}
	r := bufio.NewReader(stream)
	status, err := readStatus(r)
	if err != nil {
		return fmt.Errorf("reading the endpoint's answer: %w", err)
	}
	if status != 200 {
		return StatusError(status)
	}
	if !stop() {
		return context.Cause(ctx)
	}
	stream.SetDeadline(time.Time{})

	t.quarter = uint64(stream.StreamID()) / 4
	t.prefix = quicvarint.Append(quicvarint.Append(nil, t.quarter), contextIP)
	// The request's stream is the tunnel: it stays open, nothing more is
	// sent on it, and when the endpoint ends it the tunnel is over.
	go func() {
		err := readCapsules(&body{r: r}, cfg.Assigned, nil)
		if err == nil || err == io.EOF {
			err = errEnded
		}
		t.lose(err)
	}()
	return nil
}

// incoming reads the streams the endpoint opens, so that none of them
// waits for room. Their content changes nothing; the endpoint's settings
// are logged for whoever needs to know what it runs.
func (t *Tunnel) incoming() {
	for {
		stream, err := t.conn.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go func() {
			r := bufio.NewReader(stream)
			if typ, err := quicvarint.Read(r); err == nil && typ == streamControl {
				if settings, err := readSettings(r); err == nil {
					t.log.Debug("endpoint settings", "settings", settings)
				} else {
					t.log.Debug("endpoint settings not read", "err", err)
				}
			}
			io.Copy(io.Discard, r)
		}()
	}
}

// lose ends the tunnel, for the reason given if it is the first.
func (t *Tunnel) lose(cause error) {
	t.once.Do(func() {
		t.cause = cause
		close(t.done)
		t.conn.CloseWithError(errNoError, "")
		t.tr.Close()
		t.link.Close()
	})
}

// RTT is how long the endpoint takes to answer.
func (t *Tunnel) RTT() time.Duration { return t.conn.ConnectionStats().SmoothedRTT }

// Done is closed when the tunnel is lost, and Err then says why.
func (t *Tunnel) Done() <-chan struct{} { return t.done }

// Err returns why the tunnel was lost, or nil while it is open.
func (t *Tunnel) Err() error {
	select {
	case <-t.done:
		return t.cause
	default:
		return nil
	}
}

// Close ends the tunnel.
func (t *Tunnel) Close() error {
	t.lose(errClosed)
	return nil
}

// Send sends an IP packet into the tunnel. Like any packet it may be lost
// on the way.
func (t *Tunnel) Send(packet []byte) error {
	if len(packet) > MTU {
		return fmt.Errorf("masque: a packet of %d bytes in a tunnel that carries %d", len(packet), MTU)
	}
	buf := datagrams.Get().(*[]byte)
	b := append(append((*buf)[:0], t.prefix...), packet...)
	err := t.conn.SendDatagram(b)
	datagrams.Put(buf)
	return err
}

// datagrams holds the buffers packets are framed in.
var datagrams = sync.Pool{New: func() any {
	b := make([]byte, 0, MTU+16)
	return &b
}}

// Receive returns the next IP packet out of the tunnel. The slice is the
// caller's. It fails once the tunnel is lost, with the reason.
func (t *Tunnel) Receive(ctx context.Context) ([]byte, error) {
	for {
		b, err := t.conn.ReceiveDatagram(ctx)
		if err != nil {
			if ctx.Err() == nil {
				// The connection is gone; whatever was first to
				// notice says why.
				t.lose(err)
				return nil, t.cause
			}
			return nil, err
		}
		if packet, ok := t.packet(b); ok {
			return packet, nil
		}
	}
}

// packet returns the IP packet in a datagram, if it is one of this
// tunnel's: the datagrams of other streams and other contexts are not.
func (t *Tunnel) packet(b []byte) ([]byte, bool) {
	quarter, n, err := quicvarint.Parse(b)
	if err != nil || quarter != t.quarter {
		return nil, false
	}
	b = b[n:]
	context, n, err := quicvarint.Parse(b)
	if err != nil || context != contextIP || len(b) == n {
		return nil, false
	}
	return b[n:], true
}
