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
	"io"
	"math/big"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/quicgo/quicvarint"
	"github.com/quic-go/qpack"

	"github.com/iprodev/novracore/internal/transport"
)

// endpoint is a stand-in for a WARP MASQUE endpoint that behaves the way
// those are known to where it differs from what the RFCs ask: its settings
// do not announce extended CONNECT. It is made of QUIC streams and nothing
// of this package but the frame reader, and it records what it was sent.
// Packets are echoed.
type endpoint struct {
	addr string
	pin  Pin

	// What it does, set before the first connection.
	settings  []byte // what its control stream opens with; nil for no control stream
	status    string
	datagrams bool

	mu      sync.Mutex
	conns   []*quic.Conn
	streams []*quic.Stream
	preface []byte              // the client's control stream
	fields  []qpack.HeaderField // the request
	name    string              // the server name asked for
	device  any                 // the key of the client's certificate
}

// warpSettings are settings without extended CONNECT: HTTP datagrams under
// both identifiers, and nothing else.
var warpSettings = []byte{0x00, 0x04, 0x05, 0x33, 0x01, 0x42, 0x76, 0x01}

func startEndpoint(t *testing.T, configure func(*endpoint)) *endpoint {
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
	e := &endpoint{settings: warpSettings, status: "200", datagrams: true}
	if e.pin, err = PinOf(&key.PublicKey); err != nil {
		t.Fatal(err)
	}
	if configure != nil {
		configure(e)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := quic.Listen(udp, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
		ClientAuth:   tls.RequireAnyClientCert,
		// Packets as large as the client's, for the echo of the largest.
	}, &quic.Config{EnableDatagrams: e.datagrams, InitialPacketSize: packetSize})
	if err != nil {
		t.Fatal(err)
	}
	e.addr = udp.LocalAddr().String()
	t.Cleanup(func() {
		ln.Close()
		udp.Close()
	})
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go e.serve(conn)
		}
	}()
	return e
}

func (e *endpoint) serve(conn *quic.Conn) {
	state := conn.ConnectionState().TLS
	e.mu.Lock()
	e.conns = append(e.conns, conn)
	e.name = state.ServerName
	e.device = state.PeerCertificates[0].PublicKey
	e.mu.Unlock()

	if e.settings != nil {
		control, err := conn.OpenUniStream()
		if err != nil {
			return
		}
		control.Write(e.settings)
	}
	go func() {
		control, err := conn.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		buf := make([]byte, 64)
		n, _ := control.Read(buf)
		e.mu.Lock()
		e.preface = buf[:n]
		e.mu.Unlock()
	}()

	stream, err := conn.AcceptStream(context.Background())
	if err != nil {
		return
	}
	r := bufio.NewReader(stream)
	typ, n, err := readFrame(r)
	if err != nil || typ != frameHeaders {
		conn.CloseWithError(0x10a, "expected a request") // H3_MESSAGE_ERROR
		return
	}
	section := make([]byte, n)
	if _, err := io.ReadFull(r, section); err != nil {
		return
	}
	var fields []qpack.HeaderField
	next := qpack.NewDecoder().Decode(section)
	for {
		f, err := next()
		if err != nil {
			break
		}
		fields = append(fields, f)
	}
	e.mu.Lock()
	e.fields = fields
	e.streams = append(e.streams, stream)
	e.mu.Unlock()

	// The answer, the way a server may send it: behind a frame of a
	// reserved type and an interim answer.
	answer := []byte{0x21, 0x03, 'x', 'y', 'z'}
	answer = append(answer, headers(":status", "103")...)
	answer = append(answer, headers(":status", e.status, "server", "stand-in")...)
	if e.status == "200" {
		// Capsules, cut where frames please: one of an unknown type,
		// then the addresses 172.16.0.2/32 and 2606:4700:110::2/128.
		capsules := []byte{0x40, 0x99, 0x02, 0xaa, 0xbb}
		assign := append([]byte{0x00, 4, 172, 16, 0, 2, 32, 0x00, 6}, netip.MustParseAddr("2606:4700:110::2").AsSlice()...)
		assign = append(assign, 128)
		capsules = append(capsules, capsuleAddressAssign, byte(len(assign)))
		capsules = append(capsules, assign...)
		answer = append(answer, frameData, 3)
		answer = append(answer, capsules[:3]...)
		answer = append(answer, frameData, 0, frameData, byte(len(capsules)-3))
		answer = append(answer, capsules[3:]...)
	}
	stream.Write(answer)
	if e.status != "200" {
		stream.Close()
		return
	}

	quarter := quicvarint.Append(nil, uint64(stream.StreamID())/4)
	for {
		b, err := conn.ReceiveDatagram(context.Background())
		if err != nil {
			return
		}
		// Datagrams that are not this tunnel's packets come first: of
		// another stream, of another context, and an empty one.
		conn.SendDatagram(append([]byte{0x07, 0x00}, "another stream"...))
		conn.SendDatagram(append(append([]byte{}, quarter...), append([]byte{0x05}, "another context"...)...))
		conn.SendDatagram(append(append([]byte{}, quarter...), 0x00))
		// The packet comes back with its numbers in more bytes than
		// they need, which QUIC allows.
		if len(b) > 2 && b[0] == quarter[0] && b[1] == 0 {
			conn.SendDatagram(append([]byte{0x40, quarter[0], 0x40, 0x00}, b[2:]...))
		}
	}
}

// headers returns a frame of headers for the name and value pairs.
func headers(pairs ...string) []byte {
	var section bytes.Buffer
	enc := qpack.NewEncoder(&section)
	for i := 0; i < len(pairs); i += 2 {
		enc.WriteField(qpack.HeaderField{Name: pairs[i], Value: pairs[i+1]})
	}
	b := quicvarint.Append([]byte{frameHeaders}, uint64(section.Len()))
	return append(b, section.Bytes()...)
}

func deviceKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// link returns a datagram socket to the endpoint.
func link(t *testing.T, e *endpoint) net.PacketConn {
	t.Helper()
	conn, err := net.Dial("udp", e.addr)
	if err != nil {
		t.Fatal(err)
	}
	return transport.ConnectedPacketConn(conn)
}

func TestTunnel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for name, settings := range map[string][]byte{
		"settings without extended CONNECT": warpSettings,
		"no control stream at all":          nil,
	} {
		t.Run(name, func(t *testing.T) {
			e := startEndpoint(t, func(e *endpoint) { e.settings = settings })
			key := deviceKey(t)
			assigned := make(chan []netip.Prefix, 1)
			tun, err := Open(ctx, link(t, e), Config{
				Key: key, Pins: []Pin{{1, 2, 3}, e.pin},
				Assigned: func(p []netip.Prefix) { assigned <- p },
			})
			if err != nil {
				t.Fatal(err)
			}
			defer tun.Close()

			// What the endpoint saw is what WARP's endpoints are
			// sent.
			e.mu.Lock()
			fields, name, device := e.fields, e.name, e.device
			e.mu.Unlock()
			want := []qpack.HeaderField{
				{Name: ":authority", Value: "cloudflareaccess.com"},
				{Name: ":method", Value: "CONNECT"},
				{Name: ":path", Value: "/"},
				{Name: ":scheme", Value: "https"},
				{Name: ":protocol", Value: "cf-connect-ip"},
				{Name: "capsule-protocol", Value: "?1"},
			}
			if !reflect.DeepEqual(fields, want) {
				t.Errorf("request %v", fields)
			}
			if name != ServerName {
				t.Errorf("server name %q", name)
			}
			if !key.PublicKey.Equal(device) {
				t.Error("the certificate presented is not of the device's key")
			}

			// The addresses the endpoint assigned are handed over.
			select {
			case got := <-assigned:
				want := []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32"), netip.MustParsePrefix("2606:4700:110::2/128")}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("assigned %v", got)
				}
			case <-ctx.Done():
				t.Fatal("the assigned addresses were not handed over")
			}

			// Packets come back, the largest too, and nothing that is
			// not a packet of this tunnel comes with them.
			for _, size := range []int{1, 20, MTU} {
				packet := bytes.Repeat([]byte{byte(size)}, size)
				if err := tun.Send(packet); err != nil {
					t.Fatalf("sending %d bytes: %v", size, err)
				}
				got, err := tun.Receive(ctx)
				if err != nil || !bytes.Equal(got, packet) {
					t.Fatalf("a packet of %d bytes came back as %d bytes, %v", size, len(got), err)
				}
			}
			if err := tun.Send(make([]byte, MTU+1)); err == nil {
				t.Error("sent a packet larger than the tunnel carries")
			}
			if err := tun.Err(); err != nil {
				t.Errorf("an open tunnel has the error %v", err)
			}

			// The client's control stream: its type, and settings.
			e.mu.Lock()
			preface := e.preface
			e.mu.Unlock()
			if !bytes.Equal(preface, appendPreface(nil)) {
				t.Errorf("control stream opened with %x", preface)
			}

			// The endpoint ends the request: the tunnel is over.
			e.mu.Lock()
			e.streams[0].Close()
			e.mu.Unlock()
			select {
			case <-tun.Done():
			case <-ctx.Done():
				t.Fatal("the tunnel outlived its request")
			}
			if err := tun.Err(); err != errEnded {
				t.Errorf("lost for %v", err)
			}
			if _, err := tun.Receive(ctx); err != errEnded {
				t.Errorf("receiving on a lost tunnel: %v", err)
			}
			if err := tun.Send([]byte{1}); err == nil {
				t.Error("sent into a lost tunnel")
			}
		})
	}
}

func TestTunnelLostWithItsConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	e := startEndpoint(t, nil)
	tun, err := Open(ctx, link(t, e), Config{Key: deviceKey(t), Pins: []Pin{e.pin}})
	if err != nil {
		t.Fatal(err)
	}
	defer tun.Close()

	received := make(chan error, 1)
	go func() {
		_, err := tun.Receive(ctx)
		received <- err
	}()
	e.mu.Lock()
	e.conns[0].CloseWithError(0x100, "restarting")
	e.mu.Unlock()
	select {
	case err := <-received:
		var app *quic.ApplicationError
		if !errors.As(err, &app) || !app.Remote {
			t.Errorf("receiving on a closed connection: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("receiving outlived the connection")
	}
	if tun.Err() == nil {
		t.Error("a tunnel whose connection is closed has no error")
	}

	// Closing is safe at any time, and more than once.
	tun.Close()
	tun.Close()
}

func TestOpenRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	key := deviceKey(t)

	// A key that is not pinned: the handshake is refused, and the error
	// names the key so that it can be looked into.
	e := startEndpoint(t, nil)
	_, err := Open(ctx, link(t, e), Config{Key: key, Pins: []Pin{{1}}})
	if !errors.Is(err, ErrUntrusted) || !strings.Contains(err.Error(), strings.ToLower(hexOf(e.pin))) {
		t.Errorf("an unpinned key: %v", err)
	}
	if _, err := Open(ctx, link(t, e), Config{Key: key}); !errors.Is(err, ErrUntrusted) {
		t.Errorf("no pins at all: %v", err)
	}
	e.mu.Lock()
	if e.fields != nil {
		t.Error("a request was sent to an endpoint that is not trusted")
	}
	e.mu.Unlock()

	// An endpoint that answers with something other than a tunnel.
	e = startEndpoint(t, func(e *endpoint) { e.status = "403" })
	_, err = Open(ctx, link(t, e), Config{Key: key, Pins: []Pin{e.pin}})
	var status StatusError
	if !errors.As(err, &status) || status != 403 {
		t.Errorf("an endpoint that answers 403: %v", err)
	}

	// An endpoint that takes no datagrams cannot carry packets.
	e = startEndpoint(t, func(e *endpoint) { e.datagrams = false })
	if _, err = Open(ctx, link(t, e), Config{Key: key, Pins: []Pin{e.pin}}); err == nil || !strings.Contains(err.Error(), "datagrams") {
		t.Errorf("an endpoint without datagrams: %v", err)
	}

	// Keys of the wrong kind are refused before anything is sent.
	other, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	for _, k := range []*ecdsa.PrivateKey{nil, other} {
		if _, err := Open(ctx, link(t, e), Config{Key: k, Pins: []Pin{e.pin}}); err == nil {
			t.Error("opened a tunnel without a P-256 key")
		}
	}

	// Nothing at the other end: the attempt ends with ctx, and says so.
	silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	conn, err := net.Dial("udp", silent.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if _, err := Open(short, transport.ConnectedPacketConn(conn), Config{Key: key, Pins: []Pin{e.pin}}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an endpoint that does not answer: %v", err)
	}
	// The socket was closed with the failed attempt.
	if _, err := conn.Write([]byte{0}); err == nil {
		t.Error("the socket outlived the failed attempt")
	}
}

func hexOf(p Pin) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for _, c := range p {
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}

func TestTransient(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"the endpoint closed the connection":  {&quic.TransportError{Remote: true, ErrorCode: 0x0a}, true},
		"the endpoint's HTTP closed it":       {&quic.ApplicationError{Remote: true, ErrorCode: 0x101}, true},
		"the endpoint reset the request":      {&quic.StreamError{Remote: true, ErrorCode: 0x10c}, true},
		"wrapped":                             {errors.Join(io.EOF, &quic.ApplicationError{Remote: true}), true},
		"an alert from the endpoint":          {&quic.TransportError{Remote: true, ErrorCode: 0x131}, false},
		"this end closed the connection":      {&quic.TransportError{ErrorCode: 0x0a}, false},
		"this end's HTTP closed it":           {&quic.ApplicationError{}, false},
		"no answer":                           {&quic.IdleTimeoutError{}, false},
		"a refusal":                           {StatusError(403), false},
		"an endpoint that is not trusted":     {ErrUntrusted, false},
		"a device the endpoint does not know": {handshakeError(&quic.TransportError{Remote: true, ErrorCode: 0x131}), false},
		"the end of the time allowed":         {context.DeadlineExceeded, false},
		"nothing":                             {nil, false},
	} {
		if got := Transient(c.err); got != c.want {
			t.Errorf("%s: transient %v", name, got)
		}
	}
}

func TestHandshakeErrors(t *testing.T) {
	// The alert an endpoint is said to send for a key it does not know,
	// and the others that turn a certificate down.
	for _, code := range []quic.TransportErrorCode{0x131, 0x12a, 0x12e, 0x174} {
		denied := &quic.TransportError{Remote: true, ErrorCode: code}
		if err := handshakeError(denied); !errors.Is(err, ErrDenied) {
			t.Errorf("alert %#x became %v", uint64(code), err)
		}
	}
	// Silence is said to be silence, and stays the error it was.
	for _, err := range []error{&quic.IdleTimeoutError{}, &quic.HandshakeTimeoutError{}} {
		if got := handshakeError(err); !errors.Is(got, err) || !strings.Contains(got.Error(), "did not answer") {
			t.Errorf("%T became %v", err, got)
		}
	}
	// The same alert from this end, and other errors, mean what they say.
	for _, err := range []error{
		&quic.TransportError{ErrorCode: 0x131},
		&quic.TransportError{Remote: true, ErrorCode: 0x128}, // handshake_failure
		&quic.TransportError{Remote: true, ErrorCode: 0x178}, // no_application_protocol
		&quic.TransportError{Remote: true, ErrorCode: 0x0a},
		io.ErrUnexpectedEOF,
	} {
		if got := handshakeError(err); got != err {
			t.Errorf("%v became %v", err, got)
		}
	}
}
