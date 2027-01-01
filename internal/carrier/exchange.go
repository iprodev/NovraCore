// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/tlsfrag"
)

const (
	// udpBufferSize is the largest DNS message read from a UDP resolver.
	udpBufferSize = 4096
	// maxMessageSize is the largest DNS message there is.
	maxMessageSize = 65535
	// dialTimeout bounds connecting to a resolver, TLS handshake included.
	dialTimeout = 5 * time.Second
	// idleTimeout closes a connection to a resolver that nothing went
	// over for this long.
	idleTimeout = 30 * time.Second
)

// ErrNoAnswer is returned by Exchange when no matching response arrived
// in time.
var ErrNoAnswer = errors.New("carrier: no answer from resolver")

// Client exchanges DNS messages with one resolver. It is safe for
// concurrent use.
type Client interface {
	// Exchange sends query and waits, until ctx is done, for the response
	// that matches it. It returns the response, with the ID of the query,
	// and the round-trip time.
	Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error)
	// Close drops any connections to the resolver. Exchanges under way
	// fail.
	Close() error
}

// Options adjust how clients connect.
type Options struct {
	// Roots are the certificate authorities trusted for TLS and HTTPS
	// resolvers. Nil means the system's.
	Roots *x509.CertPool
	// Fingerprint is the TLS client imitated towards TLS and HTTPS
	// resolvers. Empty means Chrome.
	Fingerprint Fingerprint
	// Dial, if set, makes the streams to TCP, TLS and HTTPS resolvers,
	// for example through a tunnel. Nil means from this device.
	Dial func(ctx context.Context, addr netip.AddrPort) (net.Conn, error)
	// DialPacket, if set, makes the datagram sockets to UDP resolvers,
	// for example through a tunnel; packets are written to them with the
	// resolver's address. An error that is errors.ErrUnsupported (a
	// tunnel that carries no datagrams) has the resolver asked over TCP,
	// through Dial. Nil means from this device.
	DialPacket func(ctx context.Context, addr netip.AddrPort) (net.PacketConn, error)
	// Resend, if set, has a UDP resolver that is asked from this device be asked again every
	// udpResend until it answers, as one through a tunnel is (DialPacket): for a query that
	// nothing else sends again. The tunnel over DNS does that itself, and a search for
	// resolvers counts what each of them loses.
	Resend bool
	// Fragment, if set, cuts the ClientHello to TLS and HTTPS resolvers
	// into pieces (internal/tlsfrag), where they are reached from this
	// device: a censor that reads the name a resolver is asked by from
	// the first bytes of a connection does not find it.
	Fragment *tlsfrag.Fragment
	// Pins are keys, each the SHA-256 of a SubjectPublicKeyInfo, that a
	// TLS or HTTPS resolver may present in place of a certificate an
	// authority signed for its name: for resolvers of one's own, with a
	// certificate of their own making.
	Pins [][32]byte
	// ECH holds ECH configurations (an ECHConfigList each, as a DNS HTTPS
	// record gives it) by the name a resolver is asked by. A resolver
	// that has one is asked with Encrypted ClientHello: what is seen in
	// the clear is the configuration's public name, not the resolver's.
	ECH map[string][]byte
	// NameWithin, if set, has the name of a ClientHello end within so many bytes of
	// its record: a browser that has its extensions in an order of chance, as Chrome,
	// is imitated in one of those in which it does.
	NameWithin int
	// Inside, if given, goes in the ClientHello right behind its name, as an extension of a
	// kind that no server knows, and so passes over (decoy.Inside): of a browser's
	// handshake, or of Go's own with Before13.
	Inside []byte
	// Before13 has Go's own handshake (FingerprintGo) be of TLS 1.2 and no newer; and Least, if
	// set, is how many bytes its ClientHello's record has at the least then, padding what it
	// is short of. A decoy is as long as a browser's, and is seen in the place of no more
	// than there is.
	Before13 bool
	Least    int
	// Tickets, if set, are what HandshakeTLS goes on with an earlier session by, and
	// keeps what the server gives for the next: a browser's handshake alone, whose name
	// is not encrypted.
	Tickets *TicketsAt
	// DialWithin, if set, is how long a connection to an HTTPS resolver may take to be
	// made, its TLS included, whatever became of the query it was first made for: for a
	// resolver that is far, as through a tunnel over a slow line. Unset, it is given up
	// after dialTimeout, or with that query.
	DialWithin time.Duration
	// Together, if set, is how long the handshake's last message waits at the most for what
	// is said next, to go with it.
	Together time.Duration
	// Small has Chrome's hello be as it was before one of its key shares was made for the
	// day of quantum computers, and grew past what a packet holds: it is one packet then,
	// and so is the answer where it goes on with an earlier session (Tickets).
	Small bool
}

// dial opens a stream to a resolver.
func (o Options) dial(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
	if o.Dial != nil {
		return o.Dial(ctx, addr)
	}
	return sockmark.Dialer().DialContext(ctx, "tcp", addr.String())
}

// NewClient returns a client for one resolver. Nothing is sent until the
// first exchange.
func NewClient(e Endpoint, o Options) Client {
	switch e.Scheme {
	case SchemeTCP:
		return newStreamClient(func(ctx context.Context) (net.Conn, error) {
			return o.dial(ctx, e.Addr)
		})
	case SchemeTLS:
		return newStreamClient(func(ctx context.Context) (net.Conn, error) {
			conn, _, err := o.dialTLS(ctx, e, []string{"dot"})
			return conn, err
		})
	case SchemeHTTPS:
		return newHTTPSClient(e, o)
	}
	return &udpClient{addr: e.Addr, packet: o.DialPacket, resend: o.Resend || o.DialPacket != nil, tcp: newStreamClient(func(ctx context.Context) (net.Conn, error) {
		return o.dial(ctx, e.Addr)
	})}
}

// Prepare has c connect to its resolver now, and not when it is first asked, in place of
// the connection it has: one through a tunnel, which is another then. A client whose
// connections last no longer than what is asked (Options.DialWithin) does nothing.
func Prepare(c Client) {
	if p, ok := c.(interface{ Prepare() }); ok {
		p.Prepare()
	}
}

// question identifies a query so that only its genuine response is taken.
type question struct {
	id   uint16
	name string // lowercase, as resolvers may change the case
	typ  dnsmessage.Type
}

func parseQuestion(msg []byte) (question, error) {
	var p dnsmessage.Parser
	h, err := p.Start(msg)
	if err != nil {
		return question{}, err
	}
	q, err := p.Question()
	if err != nil {
		return question{}, err
	}
	return question{id: h.ID, name: strings.ToLower(q.Name.String()), typ: q.Type}, nil
}

// matches reports whether resp answers q: same ID and same question.
// Anything else is treated as forged.
func (q question) matches(resp []byte) bool {
	got, err := parseQuestion(resp)
	if err != nil {
		return false
	}
	var p dnsmessage.Parser
	h, _ := p.Start(resp)
	return h.Response && got == q
}

// withID returns msg with its DNS message ID replaced.
// withType returns the query msg asking for records of type t instead:
// its question's type, after the name (which a query never compresses).
func withType(msg []byte, t dnsmessage.Type) []byte {
	i := 12
	for i < len(msg) && msg[i] != 0 {
		i += 1 + int(msg[i])
	}
	if i+3 > len(msg) {
		return msg
	}
	out := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(out[i+1:], uint16(t))
	return out
}

func withID(msg []byte, id uint16) []byte {
	out := bytes.Clone(msg)
	out[0], out[1] = byte(id>>8), byte(id)
	return out
}

// contextError turns the end of ctx into the error Exchange reports: a
// deadline is a resolver that did not answer, a cancellation is the caller
// giving up.
func contextError(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrNoAnswer
	}
	return ctx.Err()
}

// udpClient sends every query from a socket of its own, so that an answer
// must match both the port and the ID of its query to be taken.
type udpClient struct {
	addr netip.AddrPort
	// packet, if set, opens the datagram socket a query goes over: through
	// a tunnel.
	packet func(ctx context.Context, addr netip.AddrPort) (net.PacketConn, error)
	// resend has a query be sent again every udpResend until an answer
	// comes, as a packet may be lost.
	resend bool
	// tcp asks the same resolver over TCP, for an answer that came cut
	// short over UDP (RFC 7766): the resolver takes less over UDP than
	// the answer needs.
	tcp *streamClient
}

func (c *udpClient) Exchange(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	resp, rtt, err := c.exchangeUDP(ctx, query)
	if errors.Is(err, errors.ErrUnsupported) {
		// Nothing carries datagrams to the resolver: it is asked over TCP.
		return c.tcp.Exchange(ctx, query)
	}
	if err != nil || !truncated(resp) {
		return resp, rtt, err
	}
	resp, more, err := c.tcp.Exchange(ctx, query)
	return resp, rtt + more, err
}

// truncated reports whether a response has the TC bit: cut short.
func truncated(resp []byte) bool {
	return len(resp) > 2 && resp[2]&0x02 != 0
}

func (c *udpClient) exchangeUDP(ctx context.Context, query []byte) ([]byte, time.Duration, error) {
	q, err := parseQuestion(query)
	if err != nil {
		return nil, 0, fmt.Errorf("carrier: query: %w", err)
	}
	conn, write, err := c.open(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	var mu sync.Mutex
	done := false
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		done = true
		conn.SetReadDeadline(time.Now())
		mu.Unlock()
	})
	defer stop()

	start := time.Now()
	sent := start
	if err := write(query); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, udpBufferSize)
	for {
		if c.resend {
			mu.Lock()
			if !done {
				conn.SetReadDeadline(sent.Add(udpResend))
			}
			mu.Unlock()
		}
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, 0, contextError(ctx)
			}
			if c.resend && timedOut(err) {
				sent = time.Now()
				if err := write(query); err != nil {
					return nil, 0, err
				}
				continue
			}
			return nil, 0, err
		}
		if q.matches(buf[:n]) {
			return bytes.Clone(buf[:n]), time.Since(start), nil
		}
	}
}

// timedOut reports whether a read ended at its deadline.
func timedOut(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// udpResend is how long a query is waited on before it is sent again, where
// it is (Options.Resend).
const udpResend = time.Second

// open opens the datagram socket a query goes over, and says how a packet
// is written on it: from this device, a socket connected to the resolver;
// otherwise one the caller's dialer opened.
func (c *udpClient) open(ctx context.Context) (net.PacketConn, func([]byte) error, error) {
	if c.packet == nil {
		conn, err := sockmark.DialUDP(ctx, c.addr)
		if err != nil {
			return nil, nil, err
		}
		return conn, func(b []byte) error { _, err := conn.Write(b); return err }, nil
	}
	conn, err := c.packet(ctx, c.addr)
	if err != nil {
		return nil, nil, err
	}
	to := net.UDPAddrFromAddrPort(c.addr)
	return conn, func(b []byte) error { _, err := conn.WriteTo(b, to); return err }, nil
}

func (c *udpClient) Close() error { return c.tcp.Close() }
