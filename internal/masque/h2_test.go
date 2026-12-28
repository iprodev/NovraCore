// SPDX-License-Identifier: AGPL-3.0-or-later

package masque

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"

	"github.com/iprodev/novracore/internal/quicgo/quicvarint"
)

// endpointH2 is a stand-in for a WARP MASQUE endpoint over HTTP/2, made of
// an HTTP/2 server that has nothing in common with the client. It records
// the request, and echoes the packets it is sent.
type endpointH2 struct {
	addr string
	pin  Pin

	// What it does, set before the first connection.
	status   int
	protos   []string                                 // what it speaks after the handshake
	verify   func(state tls.ConnectionState) error    // may turn the client down
	hello    func(*tls.ClientHelloInfo)               // told each ClientHello
	greeting []byte                                   // what its answer's body opens with
	echo     func(packet []byte) []byte               // what it makes of a packet
	handler  func(http.ResponseWriter, *http.Request) // in place of all of it

	mu      sync.Mutex
	conns   []net.Conn
	request *http.Request
	name    string // the server name asked for
	device  any    // the key of the client's certificate
	sent    [][]byte
	closed  chan struct{} // closed when a request's body has ended
}

func startEndpointH2(t *testing.T, configure func(*endpointH2)) *endpointH2 {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	e := &endpointH2{status: 200, protos: []string{"h2"}, echo: func(p []byte) []byte { return p }, closed: make(chan struct{})}
	if e.pin, err = PinOf(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(e)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	srv := &http.Server{
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
			NextProtos:   e.protos,
			ClientAuth:   tls.RequireAnyClientCert,
			GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				if e.hello != nil {
					e.hello(h)
				}
				return nil, nil
			},
			VerifyConnection: func(state tls.ConnectionState) error {
				e.mu.Lock()
				e.name = state.ServerName
				e.device = state.PeerCertificates[0].PublicKey
				e.mu.Unlock()
				if e.verify != nil {
					return e.verify(state)
				}
				return nil
			},
		},
		Handler: http.HandlerFunc(e.serve),
		ConnState: func(c net.Conn, state http.ConnState) {
			if state == http.StateNew {
				e.mu.Lock()
				e.conns = append(e.conns, c)
				e.mu.Unlock()
			}
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if e.protos[0] != "h2" {
		// The server speaks HTTP/2 unless it is told it has no way to.
		srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){}
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	return e
}

func (e *endpointH2) serve(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.request = r.Clone(context.Background())
	e.mu.Unlock()
	if e.handler != nil {
		e.handler(w, r)
		return
	}
	w.WriteHeader(e.status)
	w.Write(e.greeting)
	w.(http.Flusher).Flush()
	if e.status != 200 {
		return
	}
	defer close(e.closed)
	body := bufio.NewReader(r.Body)
	for {
		typ, err := quicvarint.Read(body)
		if err != nil {
			return
		}
		size, err := quicvarint.Read(body)
		if err != nil {
			return
		}
		value := make([]byte, size)
		if _, err := io.ReadFull(body, value); err != nil {
			return
		}
		e.mu.Lock()
		e.sent = append(e.sent, append(quicvarint.Append(nil, typ), value...))
		e.mu.Unlock()
		if answer := e.echo(value); answer != nil {
			w.Write(capsule(0, answer))
			w.(http.Flusher).Flush()
		}
	}
}

// capsule frames a capsule.
func capsule(typ uint64, value []byte) []byte {
	b := quicvarint.Append(nil, typ)
	b = quicvarint.Append(b, uint64(len(value)))
	return append(b, value...)
}

// openH2 opens a tunnel to the stand-in with a fresh device key.
func (e *endpointH2) open(t *testing.T, ctx context.Context, change func(*Config)) (*H2, error) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Key: key, Pins: []Pin{e.pin}}
	if change != nil {
		change(&cfg)
	}
	stream, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	tunnel, err := OpenH2(ctx, stream, cfg)
	if err == nil {
		t.Cleanup(func() { tunnel.Close() })
		e.mu.Lock()
		device := e.device
		e.mu.Unlock()
		if !key.PublicKey.Equal(device) {
			t.Errorf("the endpoint saw the key %v", device)
		}
	}
	return tunnel, err
}

// packetOf returns something that passes for an IPv4 packet, of a size.
func packetOf(size int, fill byte) []byte {
	p := bytes.Repeat([]byte{fill}, size)
	p[0] = 0x45
	return p
}

func TestH2Tunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var assigned [][]netip.Prefix
	e := startEndpointH2(t, func(e *endpointH2) {
		// An ADDRESS_ASSIGN capsule and one of a type nobody knows,
		// before any packet.
		e.greeting = append(capsule(0x01, []byte{0x00, 4, 10, 9, 0, 2, 32}), capsule(0x1f, []byte{1, 2, 3})...)
	})
	tunnel, err := e.open(t, ctx, func(c *Config) {
		c.Assigned = func(p []netip.Prefix) { assigned = append(assigned, p) }
	})
	if err != nil {
		t.Fatal(err)
	}

	// What was asked for, and how: this is what the one client known to
	// reach WARP over HTTP/2 sends.
	e.mu.Lock()
	r, name := e.request, e.name
	e.mu.Unlock()
	var fields []string
	for k, v := range r.Header {
		fields = append(fields, strings.ToLower(k)+": "+strings.Join(v, ","))
	}
	sort.Strings(fields)
	want := []string{"accept-encoding: gzip", "cf-connect-proto: cf-connect-ip", "pq-enabled: false"}
	if r.Method != "CONNECT" || r.Host != "cloudflareaccess.com:443" || r.ProtoMajor != 2 || r.URL.Path != "" ||
		!reflect.DeepEqual(fields, want) || name != ServerName {
		t.Errorf("request %s %s (%s) to %q with %q", r.Method, r.Host, r.Proto, name, fields)
	}

	// Packets of every size the tunnel carries go as DATAGRAM capsules
	// with nothing before the packet, and come back.
	for _, size := range []int{20, 63, 64, 1000, MTU} {
		packet := packetOf(size, byte(size))
		if err := tunnel.Send(packet); err != nil {
			t.Fatalf("Send of %d bytes: %v", size, err)
		}
		got, err := tunnel.Receive(ctx)
		if err != nil || !bytes.Equal(got, packet) {
			t.Fatalf("a packet of %d bytes came back as %d: %v", size, len(got), err)
		}
	}
	e.mu.Lock()
	for i, sent := range e.sent {
		if sent[0] != 0x00 || sent[1] != 0x45 {
			t.Errorf("capsule %d begins %x", i, sent[:2])
		}
	}
	e.mu.Unlock()
	if err := tunnel.Send(make([]byte, MTU+1)); err == nil {
		t.Error("a packet larger than the tunnel carries was taken")
	}
	if len(assigned) != 1 || len(assigned[0]) != 1 || assigned[0][0] != netip.MustParsePrefix("10.9.0.2/32") {
		t.Errorf("assigned addresses: %v", assigned)
	}

	// Closing ends the request, and the tunnel says why it is over.
	if tunnel.Err() != nil {
		t.Errorf("an open tunnel has the error %v", tunnel.Err())
	}
	tunnel.Close()
	select {
	case <-e.closed:
	case <-ctx.Done():
		t.Fatal("the endpoint did not see the request end")
	}
	<-tunnel.Done()
	if _, err := tunnel.Receive(ctx); !errors.Is(err, errClosed) || !errors.Is(tunnel.Err(), errClosed) {
		t.Errorf("after Close: %v, %v", err, tunnel.Err())
	}
	if err := tunnel.Send(packetOf(100, 1)); !errors.Is(err, errClosed) {
		t.Errorf("Send after Close: %v", err)
	}
}

// What an endpoint sends is read whichever of the two ways it frames a
// packet, and what is not a packet is dropped.
func TestH2Receive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	packet := packetOf(200, 7)
	six := packetOf(300, 9)
	six[0] = 0x60
	var answers [][]byte
	answers = append(answers,
		capsule(0, packet),                           // as it is
		capsule(0, append([]byte{0}, packet...)),     // behind the context ID
		capsule(0, nil),                              // nothing
		capsule(0, []byte{0}),                        // a context ID and nothing
		capsule(0, []byte{0x25, 1, 2}),               // not IP
		capsule(0, append([]byte{1}, packet...)),     // another context
		capsule(0, packetOf(MTU+1, 3)),               // larger than the tunnel carries
		capsule(0x2a, packet),                        // not a datagram
		capsule(0, bytes.Repeat([]byte{0x45}, 8000)), // far too large to look at
		append(quicvarint.Append([]byte{0x40, 0x00}, 5), // a type and a length written long
			0x45, 1, 2, 3, 4),
		capsule(0, six),
	)
	e := startEndpointH2(t, func(e *endpointH2) {
		e.echo = func([]byte) []byte { return nil }
		for _, a := range answers {
			e.greeting = append(e.greeting, a...)
		}
	})
	tunnel, err := e.open(t, ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range [][]byte{packet, packet, {0x45, 1, 2, 3, 4}, six} {
		got, err := tunnel.Receive(ctx)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("packet %d: %d bytes, %v; want %d", i, len(got), err, len(want))
		}
	}
	// Nothing else was a packet.
	short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
	defer stop()
	if got, err := tunnel.Receive(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("one more packet: %x, %v", got, err)
	}
}

// What the network sees of a connection over HTTP/2 is a browser's: Chrome's
// ClientHello, whatever the name it asks for, or without one; and nothing in it
// says WARP.
func TestTheHelloOverH2IsABrowsers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	grease := func(id uint16) bool { return id&0x0f0f == 0x0a0a && id>>8 == id&0xff }
	hello := func(change func(*Config)) *tls.ClientHelloInfo {
		t.Helper()
		var seen *tls.ClientHelloInfo
		e := startEndpointH2(t, func(e *endpointH2) { e.hello = func(h *tls.ClientHelloInfo) { seen = h } })
		tun, err := e.open(t, ctx, change)
		if err != nil {
			t.Fatal(err)
		}
		tun.Close()
		return seen
	}
	for name, change := range map[string]func(*Config){
		"a.example.test":                       func(c *Config) { c.ServerName = "a.example.test" },
		"consumer-masque.cloudflareclient.com": nil,
		"":                                     func(c *Config) { c.ServerName, c.NoServerName = "a.example.test", true },
	} {
		h := hello(change)
		if h.ServerName != name {
			t.Errorf("asked for %q, it shows %q", name, h.ServerName)
		}
		if !grease(h.CipherSuites[0]) || !slices.ContainsFunc(h.SupportedCurves, func(id tls.CurveID) bool { return grease(uint16(id)) }) || !slices.Equal(h.SupportedProtos, []string{"h2", "http/1.1"}) {
			t.Errorf("%q: not as Chrome does: ciphers %x, groups %v, protocols %v", name, h.CipherSuites, h.SupportedCurves, h.SupportedProtos)
		}
	}
}

// written is a connection that keeps what is written to it, and answers nothing.
type written struct {
	net.Conn
	sent bytes.Buffer
}

func (w *written) Write(b []byte) (int, error)     { return w.sent.Write(b) }
func (w *written) Read([]byte) (int, error)        { return 0, io.EOF }
func (w *written) Close() error                    { return nil }
func (w *written) SetDeadline(time.Time) error     { return nil }
func (w *written) SetReadDeadline(time.Time) error { return nil }

// The name a ClientHello shows is in its first packet, though the message takes two.
func TestTheNameIsInTheFirstPacket(t *testing.T) {
	const packet = 1200
	name := []byte("a.example.test")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	long := 0
	for range 64 {
		w := &written{}
		conn, _, err := browserTLS(w, Config{Key: key, ServerName: string(name), Pins: []Pin{{}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		conn.Handshake()
		sent := w.sent.Bytes()
		if at := bytes.Index(sent, name); at < 0 || at+len(name) > packet {
			t.Fatalf("the name is at %d of %d bytes", at, len(sent))
		}
		if len(sent) > packet {
			long++
		}
	}
	if long == 0 {
		t.Error("no ClientHello was longer than a packet: this tells nothing")
	}
}

func TestH2Refusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// A status that is not a tunnel.
	for _, status := range []int{401, 403, 404, 500} {
		e := startEndpointH2(t, func(e *endpointH2) { e.status = status })
		_, err := e.open(t, ctx, nil)
		var got StatusError
		if !errors.As(err, &got) || int(got) != status || TransientH2(err) || FromEndpoint(err) {
			t.Errorf("status %d: %v", status, err)
		}
	}

	// A key that is not pinned: the error names the key that came.
	e := startEndpointH2(t, nil)
	_, err := e.open(t, ctx, func(c *Config) { c.Pins = []Pin{{1}} })
	if !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), strings.ToLower(hexOf(e.pin))) || TransientH2(err) {
		t.Errorf("an endpoint with another key: %v", err)
	}
	if _, err := e.open(t, ctx, func(c *Config) { c.Pins = nil }); !errors.Is(err, ErrUntrusted) {
		t.Errorf("no pins: %v", err)
	}

	// An endpoint that turns the device's certificate down, the way TLS
	// has of saying so after the handshake: an alert.
	e = startEndpointH2(t, func(e *endpointH2) {
		e.verify = func(tls.ConnectionState) error { return errors.New("who is this") }
	})
	if _, err := e.open(t, ctx, nil); !errors.Is(err, ErrDenied) || TransientH2(err) {
		t.Errorf("a device the endpoint does not know: %v", err)
	}

	// An endpoint that does not speak HTTP/2 there.
	e = startEndpointH2(t, func(e *endpointH2) { e.protos = []string{"http/1.1"} })
	if _, err := e.open(t, ctx, nil); err == nil || errors.Is(err, ErrDenied) || TransientH2(err) || FromEndpoint(err) {
		t.Errorf("an endpoint without HTTP/2: %v", err)
	}

	// A request that is reset is the endpoint's doing, and no verdict.
	e = startEndpointH2(t, func(e *endpointH2) {
		e.handler = func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }
	})
	if _, err := e.open(t, ctx, nil); !TransientH2(err) || !FromEndpoint(err) {
		t.Errorf("a request that was reset: %v", err)
	}

	// A connection that just ends may be anybody's doing.
	e = startEndpointH2(t, func(e *endpointH2) {
		e.handler = func(http.ResponseWriter, *http.Request) {
			e.mu.Lock()
			defer e.mu.Unlock()
			for _, c := range e.conns {
				c.Close()
			}
		}
	})
	if _, err := e.open(t, ctx, nil); !TransientH2(err) || FromEndpoint(err) {
		t.Errorf("a connection that was closed: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	stream, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := OpenH2(ctx, stream, Config{Key: key, Pins: []Pin{{1}}}); !TransientH2(err) || FromEndpoint(err) {
		t.Errorf("a stream that ends before the handshake: %v", err)
	}

	// An endpoint that takes the connection and says nothing.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	if stream, err = net.Dial("tcp", silent.Addr().String()); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	start := time.Now()
	_, err = OpenH2(short, stream, Config{Key: key, Pins: []Pin{{1}}})
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "did not answer in time") || TransientH2(err) || time.Since(start) > 5*time.Second {
		t.Errorf("a silent endpoint, after %v: %v", time.Since(start), err)
	}
	// And one that answers the handshake and not the request.
	e = startEndpointH2(t, func(e *endpointH2) {
		e.handler = func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }
	})
	short, stop = context.WithTimeout(ctx, 500*time.Millisecond)
	defer stop()
	if _, err := e.open(t, short, nil); !errors.Is(err, context.DeadlineExceeded) || TransientH2(err) {
		t.Errorf("an endpoint that does not answer the request: %v", err)
	}

	// A key that is not a P-256 key is not presented at all.
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if stream, err = net.Dial("tcp", silent.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenH2(ctx, stream, Config{Key: other}); err == nil {
		t.Error("a P-384 key was taken")
	}
}

// A stream that broke is told from one that ran out of time, and from an
// endpoint's alert, whatever the system calls the break.
func TestH2Cut(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"the end of the stream":   {io.EOF, true},
		"an end in mid-record":    {io.ErrUnexpectedEOF, true},
		"a reset while reading":   {&net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}, true},
		"a pipe broken on write":  {&net.OpError{Op: "write", Net: "tcp", Err: errors.New("broken pipe")}, true},
		"a reset, wrapped":        {fmt.Errorf("reading: %w", &net.OpError{Op: "read", Err: errors.New("wsarecv: forcibly closed")}), true},
		"a connection closed":     {net.ErrClosed, true},
		"a read that timed out":   {&net.OpError{Op: "read", Err: os.ErrDeadlineExceeded}, false},
		"an alert":                {&net.OpError{Op: "remote error", Err: errors.New("tls: access denied")}, false},
		"a path that leads away":  {&net.OpError{Op: "dial", Err: errors.New("network is unreachable")}, false},
		"a status":                {StatusError(403), false},
		"the end of the time":     {context.DeadlineExceeded, false},
		"an endpoint not trusted": {ErrUntrusted, false},
	} {
		if got := h2Cut(c.err); got != c.want {
			t.Errorf("%s: cut %v", name, got)
		}
		if FromEndpoint(c.err) {
			t.Errorf("%s: taken for the endpoint's word", name)
		}
	}
}

// A tunnel that is lost says so, and why.
func TestH2Lost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// The endpoint ends the answer.
	release := make(chan struct{})
	e := startEndpointH2(t, func(e *endpointH2) {
		e.handler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-release
		}
	})
	tunnel, err := e.open(t, ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if _, err := tunnel.Receive(ctx); !errors.Is(err, errEnded) {
		t.Errorf("the answer ended: %v", err)
	}
	<-tunnel.Done()

	// The connection goes away under the tunnel.
	e = startEndpointH2(t, nil)
	if tunnel, err = e.open(t, ctx, nil); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	for _, c := range e.conns {
		c.Close()
	}
	e.mu.Unlock()
	if _, err := tunnel.Receive(ctx); err == nil || errors.Is(err, errEnded) || errors.Is(err, errClosed) {
		t.Errorf("the connection was closed: %v", err)
	}
	select {
	case <-tunnel.Done():
	case <-ctx.Done():
		t.Fatal("the tunnel is not done")
	}
	// Receive gives way to its context while the tunnel is open.
	e = startEndpointH2(t, nil)
	if tunnel, err = e.open(t, ctx, nil); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if _, err := tunnel.Receive(short); !errors.Is(err, context.DeadlineExceeded) || tunnel.Err() != nil {
		t.Errorf("Receive with a context that ends: %v, tunnel %v", err, tunnel.Err())
	}
}

// Send does not wait for an endpoint that does not read.
func TestH2SendDoesNotWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	release := make(chan struct{})
	defer close(release)
	e := startEndpointH2(t, func(e *endpointH2) {
		e.handler = func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-release // the request's body is never read
		}
	})
	tunnel, err := e.open(t, ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Far more than the endpoint's window and the queue hold together.
	packet := packetOf(MTU, 1)
	start := time.Now()
	for range 20000 {
		if err := tunnel.Send(packet); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("sending into a stream that is full took %v", took)
	}
	if tunnel.Err() != nil {
		t.Errorf("the tunnel was lost: %v", tunnel.Err())
	}
}

// takesNoMore is a connection that, once told to, takes nothing more: a write
// waits until it is closed.
type takesNoMore struct {
	net.Conn
	stuck  atomic.Bool
	waits  atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (c *takesNoMore) Write(p []byte) (int, error) {
	if c.stuck.Load() {
		c.waits.Store(true)
		<-c.closed
		return 0, net.ErrClosed
	}
	return c.Conn.Write(p)
}

func (c *takesNoMore) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A tunnel whose connection takes nothing more is closed all the same, though a
// write is stuck on it and what came was not all read.
func TestH2ClosedWhileAWriteIsStuck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	e := startEndpointH2(t, nil)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := net.Dial("tcp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	conn := &takesNoMore{Conn: stream, closed: make(chan struct{})}
	tunnel, err := OpenH2(ctx, conn, Config{Key: key, Pins: []Pin{e.pin}})
	if err != nil {
		t.Fatal(err)
	}
	// What the endpoint sends back is not received: more than the tunnel's
	// queue of it stays unread.
	packet := packetOf(MTU, 1)
	for range 3 * h2Queue {
		tunnel.Send(packet)
		time.Sleep(50 * time.Microsecond)
	}
	time.Sleep(200 * time.Millisecond)
	conn.stuck.Store(true)
	for end := time.Now().Add(10 * time.Second); !conn.waits.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no write was stuck")
		}
		tunnel.Send(packet)
	}
	began := time.Now()
	closed := make(chan struct{})
	go func() { tunnel.Close(); close(closed) }()
	select {
	case <-closed:
		if took := time.Since(began); took > time.Second {
			t.Errorf("closed in %v", took)
		}
	case <-time.After(5 * time.Second):
		t.Error("not closed within 5 s")
		conn.Close()
	}
}

// speaksSecond is a connection whose writes wait until something was read
// from it: a server on it says nothing before it was spoken to.
type speaksSecond struct {
	net.Conn
	spoken chan struct{}
	once   sync.Once
}

func (c *speaksSecond) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.once.Do(func() { close(c.spoken) })
	}
	return n, err
}

func (c *speaksSecond) Write(p []byte) (int, error) {
	<-c.spoken
	return c.Conn.Write(p)
}

// ownTimeouts is a connection that says a deadline passed in words of its
// own, as the streams of a session and the connections inside a tunnel do.
type ownTimeouts struct{ net.Conn }

type ownTimeout struct{}

func (ownTimeout) Error() string   { return "timeout" }
func (ownTimeout) Timeout() bool   { return true }
func (ownTimeout) Temporary() bool { return true }

func (c ownTimeouts) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = ownTimeout{}
	}
	return n, err
}

// After the handshake the endpoint has the first word, so that an alert is
// not lost. A server may leave the first word to the client all the same;
// the tunnel opens then too, a little later.
func TestH2EndpointThatSpeaksSecond(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := PinOf(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn := tls.Server(raw, &tls.Config{
					Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
					NextProtos:   []string{"h2"},
					ClientAuth:   tls.RequireAnyClientCert,
				})
				if conn.HandshakeContext(ctx) != nil {
					return
				}
				(&http2.Server{}).ServeConn(&speaksSecond{Conn: conn, spoken: make(chan struct{})}, &http2.ServeConnOpts{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.WriteHeader(200)
						w.(http.Flusher).Flush()
						body := bufio.NewReader(r.Body)
						for {
							if _, err := quicvarint.Read(body); err != nil {
								return
							}
							size, err := quicvarint.Read(body)
							if err != nil {
								return
							}
							value := make([]byte, size)
							if _, err := io.ReadFull(body, value); err != nil {
								return
							}
							w.Write(capsule(0, value))
							w.(http.Flusher).Flush()
						}
					}),
				})
			}()
		}
	}()

	device, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	stream, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	tunnel, err := OpenH2(ctx, stream, Config{Key: device, Pins: []Pin{pin}})
	if err != nil {
		t.Fatalf("an endpoint that speaks second: %v", err)
	}
	defer tunnel.Close()
	if took := time.Since(start); took < h2FirstWordMin || took > h2FirstWordMax+2*time.Second {
		t.Errorf("the tunnel opened after %v", took)
	}
	packet := packetOf(500, 5)
	if err := tunnel.Send(packet); err != nil {
		t.Fatal(err)
	}
	if got, err := tunnel.Receive(ctx); err != nil || !bytes.Equal(got, packet) {
		t.Errorf("a packet came back as %d bytes: %v", len(got), err)
	}

	// The stream under the tunnel need not be a connection of the
	// system's, and other kinds have other errors for a deadline that
	// passed. The wait for the first word ends the same way on them.
	if stream, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	over, err := OpenH2(ctx, ownTimeouts{stream}, Config{Key: device, Pins: []Pin{pin}})
	if err != nil {
		t.Fatalf("over a stream with a timeout of its own: %v", err)
	}
	if err := over.Send(packet); err != nil {
		t.Fatal(err)
	}
	if got, err := over.Receive(ctx); err != nil || !bytes.Equal(got, packet) {
		t.Errorf("over a stream with a timeout of its own, a packet came back as %d bytes: %v", len(got), err)
	}
	over.Close()

	// The wait for the first word is not longer than the time there is.
	if stream, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	start = time.Now()
	late, err := OpenH2(short, stream, Config{Key: device, Pins: []Pin{pin}})
	if err == nil {
		// The endpoint answered in what was left of the time.
		late.Close()
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("with a hundred milliseconds: %v", err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("with a hundred milliseconds, the attempt took %v", took)
	}
}
