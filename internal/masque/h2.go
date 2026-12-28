// SPDX-License-Identifier: AGPL-3.0-or-later

package masque

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/quicgo/quicvarint"
)

// The tunnel over HTTP/2, for networks that do not let QUIC through: TLS
// on a stream, one CONNECT request, and the packets as DATAGRAM capsules
// in the bodies of the request and its answer. It is what WARP's clients
// fall back to.
//
// Unlike the HTTP/3 in this package, the HTTP/2 is a library's: nothing an
// endpoint does here is known to stand in a client's way. What is asked
// for, and how, is what the one client known to reach WARP this way sends.
//
// A tunnel in a stream is a poor tunnel. A lost segment holds back
// everything behind it, and the streams inside the tunnel, which have loss
// recovery of their own, see the delay and not the loss. It is for where
// nothing better gets out.

const (
	// h2Authority is what the request names: the HTTP/3 request's
	// authority, with the port.
	h2Authority = authority + ":443"

	// h2Queue is how many packets wait to be written. The stream takes
	// them as fast as its peer reads; a packet that finds the queue full
	// is lost, like one that finds a link's queue full, which is how the
	// senders inside the tunnel learn to slow down. h2Write is the most
	// that goes into one write, so that packets that waited share a
	// frame.
	h2Queue = 128
	h2Write = 16 << 10

	// The connection is pinged when nothing has come for h2Idle, and
	// given up when no answer comes within h2Ping.
	h2Idle = 20 * time.Second
	h2Ping = 15 * time.Second

	// After the handshake the endpoint is given twice as long as the
	// handshake took to say something first, within these bounds.
	h2FirstWordMin = 250 * time.Millisecond
	h2FirstWordMax = 2 * time.Second
	// h2Polite is how long a tunnel is given to be closed as HTTP/2 is.
	h2Polite = 200 * time.Millisecond
)

// H2 is an open tunnel over HTTP/2. Its methods may be called from any
// goroutine.
type H2 struct {
	stream net.Conn // what conn runs over
	conn   net.Conn // the TLS connection
	cc     *http2.ClientConn
	body   *io.PipeWriter     // the request's body
	answer io.ReadCloser      // the answer's
	cancel context.CancelFunc // ends the request
	out    chan *[]byte       // capsules to write
	in     chan []byte        // packets read
	log    *slog.Logger

	once  sync.Once
	cause error // why the tunnel was lost; set once
	done  chan struct{}
}

// OpenH2 opens a tunnel over HTTP/2 to the endpoint at the other end of
// stream. The tunnel owns stream from here on, and closes it, also when
// OpenH2 fails.
func OpenH2(ctx context.Context, stream net.Conn, cfg Config) (*H2, error) {
	t, err := openH2(ctx, stream, cfg)
	if err != nil {
		stream.Close()
	}
	return t, err
}

func openH2(ctx context.Context, stream net.Conn, cfg Config) (*H2, error) {
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	conn, untrusted, err := browserTLS(stream, cfg, nil)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	if err := conn.HandshakeContext(ctx); err != nil {
		if *untrusted != nil {
			return nil, *untrusted
		}
		return nil, streamError(ctx, err)
	}
	phase.Mark(ctx, phase.Handshake)
	if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
		return nil, fmt.Errorf("the endpoint does not speak HTTP/2 here (it chose %q)", got)
	}

	// With TLS 1.3 this end's handshake is over before the endpoint has
	// seen the device's certificate, and the alert of an endpoint that
	// does not know the device comes afterwards. Were the request sent
	// meanwhile, the endpoint would close on data it has not read, and a
	// connection closed that way is reset, which can cost this end the
	// alert: it would see a stream that broke and never learn why. So
	// the endpoint has the first word. One that takes the device says
	// its settings, as HTTP/2 servers do without being asked; one that
	// says nothing for a while is spoken to anyway.
	wait := min(max(2*time.Since(start), h2FirstWordMin), h2FirstWordMax)
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait {
		wait = time.Until(deadline)
	}
	first := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(wait))
	n, err := conn.Read(first)
	conn.SetReadDeadline(time.Time{})
	if n == 0 && err != nil && !timedOut(err) {
		return nil, streamError(ctx, err)
	}

	// The library reads the connection on its own from here, and when
	// that ends before the request was sent it says only that there is
	// no connection. Why there is none is in what the read ended with.
	read := &readNoter{Conn: conn, first: first[:n]}
	transport := &http2.Transport{ReadIdleTimeout: h2Idle, PingTimeout: h2Ping}
	cc, err := transport.NewClientConn(read)
	if err != nil {
		return nil, streamError(ctx, err)
	}
	// The request lives as long as the tunnel, and until it is answered
	// no longer than ctx.
	lifetime, cancel := context.WithCancel(context.Background())
	stop := context.AfterFunc(ctx, cancel)
	reader, writer := io.Pipe()
	req, err := http.NewRequestWithContext(lifetime, http.MethodConnect, "https://"+h2Authority, reader)
	if err == nil {
		req.Host = h2Authority
		req.ContentLength = -1
		// An empty User-Agent is how the library is told to send none.
		req.Header = http.Header{
			"Cf-Connect-Proto": {protocol},
			"Pq-Enabled":       {"false"},
			"User-Agent":       {""},
		}
	}
	var resp *http.Response
	if err == nil {
		resp, err = cc.RoundTrip(req)
	}
	if err == nil && (resp.StatusCode < 200 || resp.StatusCode > 299) {
		resp.Body.Close()
		err = StatusError(resp.StatusCode)
	}
	if err == nil && !stop() {
		resp.Body.Close()
		err = context.Cause(ctx)
	}
	if err != nil {
		if ended := read.ended(); ended != nil && !errors.As(err, new(StatusError)) {
			err = ended
		}
		stop()
		cancel()
		writer.Close()
		cc.Close()
		return nil, streamError(ctx, err)
	}

	t := &H2{
		stream: stream, conn: conn, cc: cc, body: writer, answer: resp.Body, cancel: cancel,
		out: make(chan *[]byte, h2Queue), in: make(chan []byte, h2Queue),
		log: log, done: make(chan struct{}),
	}
	go t.write()
	go t.read(cfg)
	return t, nil
}

// browserTLS returns the TLS connection a tunnel over HTTP/2 is made on, not yet
// handshaken, and where the reason is kept when it is this end that refuses the
// endpoint. Its first message is a browser's (Chrome's) in every byte: who reads
// it sees a browser ask for the name. known, if not nil, is called once the
// endpoint presented a key that is among the pins.
func browserTLS(stream net.Conn, cfg Config, known func()) (*utls.UConn, *error, error) {
	cert, check, untrusted, err := cfg.device()
	if err != nil {
		return nil, nil, err
	}
	var least uint16
	if cfg.ECH != nil {
		least = utls.VersionTLS13
	}
	conn, err := carrier.BrowserConn(stream, &utls.Config{
		MinVersion:                     least,
		EncryptedClientHelloConfigList: cfg.ECH,
		ServerName:                     cfg.serverName(),
		// Presented whatever the endpoint says it accepts, as over QUIC.
		GetClientCertificate: func(*utls.CertificateRequestInfo) (*utls.Certificate, error) {
			return &utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey}, nil
		},
		InsecureSkipVerify: true, // the key is looked at instead
		VerifyConnection: func(state utls.ConnectionState) error {
			err := check(state.PeerCertificates)
			if err == nil && known != nil {
				known()
			}
			return err
		},
	}, carrier.FingerprintChrome, nil)
	if err != nil {
		return nil, nil, err
	}
	if cfg.serverName() == "" {
		if err := conn.RemoveSNIExtension(); err != nil {
			return nil, nil, err
		}
	}
	nameAhead(conn.Extensions)
	return conn, untrusted, nil
}

// nameAhead puts the server name ahead of the key shares, where it is not. Chrome
// has its extensions in an order of chance, and one of the shares is so long that a
// ClientHello takes two packets: the name is in the first of them if it is ahead of
// the shares, and may be in the second if it is behind. A network that lets by what
// shows a name it knows, and looks at one packet, is to find it there.
func nameAhead(exts []utls.TLSExtension) {
	name := slices.IndexFunc(exts, func(e utls.TLSExtension) bool { _, ok := e.(*utls.SNIExtension); return ok })
	shares := slices.IndexFunc(exts, func(e utls.TLSExtension) bool { _, ok := e.(*utls.KeyShareExtension); return ok })
	if shares >= 0 && name > shares {
		exts[name], exts[shares] = exts[shares], exts[name]
	}
}

// timedOut reports whether a read ended because its deadline passed. The
// stream may be of any kind (a connection of the system's, a stream of a
// session, a connection inside another tunnel) and each kind has an error
// of its own for this; what they share is that they say so when asked.
func timedOut(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// readNoter is a TLS connection that begins with what was already read of
// it, and remembers what reading it ended with.
type readNoter struct {
	net.Conn
	first []byte
	mu    sync.Mutex
	err   error
}

func (r *readNoter) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	n, err := r.Conn.Read(p)
	if err != nil {
		r.mu.Lock()
		if r.err == nil {
			r.err = err
		}
		r.mu.Unlock()
	}
	return n, err
}

func (r *readNoter) ended() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

// streamError says what an error on the way to a tunnel means, where that
// is known.
func streamError(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		// Whatever broke, it broke because the time was up.
		return fmt.Errorf("the endpoint did not answer in time: %w", context.Cause(ctx))
	}
	// An alert is an error of the network's making only by its type; the
	// text is what says which alert it was.
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" {
		for _, name := range deniedAlerts {
			if op.Err.Error() == "tls: "+name {
				return fmt.Errorf("%w: %s (%v)", ErrDenied, deniedWhy, err)
			}
		}
	}
	return err
}

// write puts the capsules that wait into the request's body, those that
// wait together in one write.
func (t *H2) write() {
	batch := make([]byte, 0, h2Write+MTU+16)
	for {
		select {
		case b := <-t.out:
			batch = append(batch[:0], *b...)
			capsules.Put(b)
		case <-t.done:
			return
		}
	more:
		for len(batch) < h2Write {
			select {
			case b := <-t.out:
				batch = append(batch, *b...)
				capsules.Put(b)
			default:
				break more
			}
		}
		if _, err := t.body.Write(batch); err != nil {
			t.lose(err)
			return
		}
	}
}

// read takes the capsules out of the answer's body until it ends, which
// ends the tunnel.
func (t *H2) read(cfg Config) {
	err := readCapsules(t.answer, cfg.Assigned, func(b []byte) {
		// The packet as it is, or behind the context ID a datagram has
		// in HTTP/3. No IP packet begins with a zero, so one look
		// tells.
		if len(b) > 0 && b[0] == contextIP {
			b = b[1:]
		}
		if len(b) == 0 || len(b) > MTU || (b[0]>>4 != 4 && b[0]>>4 != 6) {
			return
		}
		select {
		case t.in <- append([]byte(nil), b...):
		case <-t.done:
		}
	})
	if err == nil || err == io.EOF {
		err = errEnded
	}
	t.lose(err)
}

// lose ends the tunnel, for the reason given if it is the first.
func (t *H2) lose(cause error) {
	t.once.Do(func() {
		t.cause = cause
		close(t.done)
		t.cancel()
		t.body.CloseWithError(cause)
		// A write the connection takes no more of would hold these up for
		// good: then it is closed under them.
		cut := time.AfterFunc(h2Polite, func() { t.stream.Close() })
		t.answer.Close()
		t.cc.Close()
		t.conn.Close()
		cut.Stop()
	})
}

// Done is closed when the tunnel is lost, and Err then says why.
func (t *H2) Done() <-chan struct{} { return t.done }

// Err returns why the tunnel was lost, or nil while it is open.
func (t *H2) Err() error {
	select {
	case <-t.done:
		return t.cause
	default:
		return nil
	}
}

// Close ends the tunnel.
func (t *H2) Close() error {
	t.lose(errClosed)
	return nil
}

// capsules holds the buffers packets are framed in.
var capsules = sync.Pool{New: func() any {
	b := make([]byte, 0, MTU+16)
	return &b
}}

// Send sends an IP packet into the tunnel. It does not wait: a packet that
// finds the queue full is lost, as it may be anywhere on its way.
func (t *H2) Send(packet []byte) error {
	if len(packet) > MTU {
		return fmt.Errorf("masque: a packet of %d bytes in a tunnel that carries %d", len(packet), MTU)
	}
	select {
	case <-t.done:
		return t.cause
	default:
	}
	buf := capsules.Get().(*[]byte)
	b := quicvarint.Append((*buf)[:0], capsuleDatagram)
	b = quicvarint.Append(b, uint64(len(packet)))
	*buf = append(b, packet...)
	select {
	case t.out <- buf:
	default:
		capsules.Put(buf)
	}
	return nil
}

// Receive returns the next IP packet out of the tunnel. The slice is the
// caller's. It fails once the tunnel is lost, with the reason.
func (t *H2) Receive(ctx context.Context) ([]byte, error) {
	select {
	case packet := <-t.in:
		return packet, nil
	default:
	}
	select {
	case packet := <-t.in:
		return packet, nil
	case <-t.done:
		return nil, t.cause
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// h2FromEndpoint reports whether an error is something the endpoint said
// inside the TLS connection: a request it reset, a connection it wound up.
func h2FromEndpoint(err error) bool {
	var stream http2.StreamError
	if errors.As(err, &stream) {
		// This end resets streams too; the library marks the ones
		// that came from the peer, by a cause it does not export.
		return stream.Cause != nil && stream.Cause.Error() == "received from peer"
	}
	var goAway http2.GoAwayError
	return errors.As(err, &goAway)
}

// h2Cut reports whether an error is the stream under the tunnel ending
// without a word, or breaking: the endpoint may have closed it, or anything
// on the way.
func h2Cut(err error) bool {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		strings.Contains(err.Error(), "http2: client conn is closed") {
		return true
	}
	// A reset, a broken pipe, and what other systems call them: reading
	// or writing the stream failed, and not for want of time.
	var op *net.OpError
	return errors.As(err, &op) && (op.Op == "read" || op.Op == "write") && !op.Timeout()
}
