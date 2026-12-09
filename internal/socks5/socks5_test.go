// SPDX-License-Identifier: AGPL-3.0-or-later

package socks5

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// pipeDialer "connects" by returning one end of a pipe whose other end
// echoes, or fails with a fixed code.
type pipeDialer struct {
	fail transport.DialCode
	got  chan transport.Address
}

func (d *pipeDialer) DialStream(_ context.Context, dst transport.Address) (net.Conn, error) {
	d.got <- dst
	if d.fail != transport.DialOK {
		return nil, &transport.DialError{Code: d.fail}
	}
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a, nil
}

func startServer(t *testing.T, d transport.StreamDialer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { (&Server{Dialer: d}).Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

func TestConnectThroughServer(t *testing.T) {
	d := &pipeDialer{got: make(chan transport.Address, 1)}
	addr := startServer(t, d)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	dst, _ := transport.ParseAddress("example.com:443")
	if err := Connect(conn, dst); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if got := <-d.got; got != dst {
		t.Errorf("server dialed %v, want %v", got, dst)
	}
	conn.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "hello" {
		t.Errorf("echo = %q, %v", buf, err)
	}
}

func TestFailureCodeReachesClient(t *testing.T) {
	d := &pipeDialer{fail: transport.DialHostUnreachable, got: make(chan transport.Address, 1)}
	addr := startServer(t, d)
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst, _ := transport.ParseAddress("[2001:db8::1]:80")
	if code := transport.CodeOf(Connect(conn, dst)); code != transport.DialHostUnreachable {
		t.Errorf("code = %v, want host unreachable", code)
	}
}

func TestAuthentication(t *testing.T) {
	d := &pipeDialer{got: make(chan transport.Address, 1)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { (&Server{Dialer: d, Username: "hemn", Password: "s3cret"}).Serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()

	// greet offers methods and returns the one the server chose.
	greet := func(methods ...byte) (net.Conn, byte) {
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		conn.Write(append([]byte{5, byte(len(methods))}, methods...))
		reply := make([]byte, 2)
		io.ReadFull(conn, reply)
		return conn, reply[1]
	}
	// login sends a username and password and returns the status.
	login := func(conn net.Conn, user, pass string) byte {
		msg := append([]byte{1, byte(len(user))}, user...)
		msg = append(append(msg, byte(len(pass))), pass...)
		conn.Write(msg)
		reply := make([]byte, 2)
		io.ReadFull(conn, reply)
		return reply[1]
	}

	// Without the method, nothing is accepted.
	if _, method := greet(methodNoAuth); method != methodNone {
		t.Errorf("server that requires a password chose method %d for a client offering none", method)
	}
	// Wrong credentials are refused and the connection is closed.
	for _, c := range [][2]string{{"hemn", "wrong"}, {"other", "s3cret"}, {"", ""}, {"hemn", "s3cret1"}} {
		conn, method := greet(methodNoAuth, methodUserPass)
		if method != methodUserPass {
			t.Fatalf("method %d, want username/password", method)
		}
		if status := login(conn, c[0], c[1]); status == 0 {
			t.Errorf("%q/%q accepted", c[0], c[1])
		}
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("after a refused login: %v, want the connection closed", err)
		}
	}
	// The right ones open the way to CONNECT.
	conn, _ := greet(methodUserPass)
	if status := login(conn, "hemn", "s3cret"); status != 0 {
		t.Fatalf("right credentials refused with status %d", status)
	}
	conn.Write([]byte{5, 1, 0, 3, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g', 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[1] != 0 {
		t.Fatalf("CONNECT after login: %v, %v", rep, err)
	}
	if got := <-d.got; got.String() != "example.org:80" {
		t.Errorf("dialled %s", got)
	}
}

func TestServerRejectsUnsupportedRequests(t *testing.T) {
	addr := startServer(t, &pipeDialer{got: make(chan transport.Address, 1)})

	// Only username/password offered: no acceptable method.
	conn, _ := net.Dial("tcp", addr)
	conn.Write([]byte{5, 1, 2})
	reply := make([]byte, 2)
	io.ReadFull(conn, reply)
	if reply[1] != methodNone {
		t.Errorf("method reply = %v, want 0xff", reply)
	}
	conn.Close()

	// BIND is not supported.
	conn, _ = net.Dial("tcp", addr)
	defer conn.Close()
	conn.Write([]byte{5, 1, 0})
	io.ReadFull(conn, reply)
	conn.Write([]byte{5, 2, 0, 1, 1, 2, 3, 4, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[1] != byte(transport.DialCommandNotSupported) {
		t.Errorf("BIND reply = %v, %v", rep, err)
	}
}

// echoPackets is a packet dialer whose sockets answer every datagram with
// itself, prefixed by the destination they were dialled for.
type echoPackets struct {
	dialled chan transport.Address
}

func (d *echoPackets) DialPacket(_ context.Context, dst transport.Address) (net.PacketConn, error) {
	d.dialled <- dst
	if dst.Port() == 9 {
		return nil, &transport.DialError{Code: transport.DialNotAllowed}
	}
	return &echoConn{dst: dst.String(), in: make(chan []byte, 16), closed: make(chan struct{})}, nil
}

type echoConn struct {
	dst    string
	in     chan []byte
	closed chan struct{}
	once   sync.Once
}

func (c *echoConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.in <- append([]byte(c.dst+" "), p...)
	return len(p), nil
}

func (c *echoConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case m := <-c.in:
		return copy(p, m), transport.PeerAddr{}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *echoConn) Close() error                     { c.once.Do(func() { close(c.closed) }); return nil }
func (c *echoConn) LocalAddr() net.Addr              { return transport.PeerAddr{} }
func (c *echoConn) SetDeadline(time.Time) error      { return nil }
func (c *echoConn) SetReadDeadline(time.Time) error  { return nil }
func (c *echoConn) SetWriteDeadline(time.Time) error { return nil }

func TestUDPAssociate(t *testing.T) {
	packets := &echoPackets{dialled: make(chan transport.Address, 8)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&Server{Dialer: &pipeDialer{got: make(chan transport.Address, 1)}, PacketDialer: packets}).Serve(ctx, ln)
		close(done)
	}()
	defer func() { cancel(); <-done }()

	// Ask for an association and learn where to send datagrams.
	control, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	control.SetDeadline(time.Now().Add(3 * time.Second))
	control.Write([]byte{5, 1, 0})
	io.ReadFull(control, make([]byte, 2))
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 3)
	if _, err := io.ReadFull(control, rep); err != nil || rep[1] != 0 {
		t.Fatalf("UDP ASSOCIATE reply %v, %v", rep, err)
	}
	relay, err := transport.ReadAddress(control)
	if err != nil {
		t.Fatal(err)
	}
	if ip, ok := relay.IP(); !ok || !ip.IsLoopback() || relay.Port() == 0 {
		t.Fatalf("relay address %s", relay)
	}

	socket, err := net.Dial("udp", relay.String())
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	socket.SetDeadline(time.Now().Add(3 * time.Second))
	// datagram wraps data in the header for dst.
	datagram := func(dst string, data string) []byte {
		addr, _ := transport.ParseAddress(dst)
		return append(transport.AppendAddress([]byte{0, 0, 0}, addr), data...)
	}
	// exchange sends one datagram and returns the source and data of the
	// answer.
	exchange := func(dst, data string) (string, string) {
		t.Helper()
		if _, err := socket.Write(datagram(dst, data)); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		n, err := socket.Read(buf)
		if err != nil {
			t.Fatalf("no answer from %s: %v", dst, err)
		}
		src, payload, err := parseDatagram(buf[:n])
		if err != nil {
			t.Fatalf("answer header: %v", err)
		}
		return src.String(), string(payload)
	}

	for _, dst := range []string{"192.0.2.1:53", "example.org:443", "[2001:db8::1]:123"} {
		for i := 0; i < 3; i++ {
			src, data := exchange(dst, "hello")
			if src != dst || data != dst+" hello" {
				t.Errorf("to %s: answer %q from %s", dst, data, src)
			}
		}
		// One flow for the three datagrams.
		if got := <-packets.dialled; got.String() != dst {
			t.Errorf("dialled %s, want %s", got, dst)
		}
	}
	if len(packets.dialled) != 0 {
		t.Errorf("%d more flows dialled than destinations", len(packets.dialled))
	}

	// Fragments and garbage are dropped; a destination that cannot be
	// dialled gets no answer; none of that disturbs the others.
	frag := datagram("192.0.2.1:53", "fragment")
	frag[2] = 1
	socket.Write(frag)
	socket.Write([]byte{0, 0})
	socket.Write(datagram("192.0.2.9:9", "refused"))
	if src, data := exchange("192.0.2.1:53", "again"); src != "192.0.2.1:53" || data != "192.0.2.1:53 again" {
		t.Errorf("after bad datagrams: %q from %s", data, src)
	}

	// The association ends with its TCP connection.
	control.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		socket.Write(datagram("192.0.2.1:53", "late"))
		socket.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := socket.Read(make([]byte, 64)); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("association still answering after its TCP connection closed")
		}
	}
}

func TestUDPAssociateNeedsAPacketDialer(t *testing.T) {
	addr := startServer(t, &pipeDialer{got: make(chan transport.Address, 1)})
	conn, _ := net.Dial("tcp", addr)
	defer conn.Close()
	conn.Write([]byte{5, 1, 0})
	io.ReadFull(conn, make([]byte, 2))
	conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(conn, rep); err != nil || rep[1] != byte(transport.DialCommandNotSupported) {
		t.Errorf("UDP ASSOCIATE without a packet dialer: %v, %v", rep, err)
	}
}

// packetsOf is a packet dialer for a server that is only asked whether it
// has one.
type packetsOf struct{}

func (packetsOf) DialPacket(context.Context, transport.Address) (net.PacketConn, error) {
	return nil, errors.New("not in this test")
}

// A server whose dialer carries datagrams at some times and not at others
// is asked with every request, and says no when the answer is no: a client
// that is told can fall back on TCP.
func TestUDPAssociateAsksWhetherDatagramsAreCarried(t *testing.T) {
	var carried atomic.Bool
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	server := &Server{
		Dialer: &pipeDialer{got: make(chan transport.Address, 1)}, PacketDialer: packetsOf{},
		Datagrams: carried.Load,
	}
	go func() { server.Serve(ctx, ln); close(done) }()
	defer func() { cancel(); <-done }()

	associate := func() byte {
		t.Helper()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		conn.Write([]byte{5, 1, 0})
		io.ReadFull(conn, make([]byte, 2))
		conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		rep := make([]byte, 10)
		if _, err := io.ReadFull(conn, rep); err != nil {
			t.Fatal(err)
		}
		return rep[1]
	}
	if code := associate(); code != byte(transport.DialCommandNotSupported) {
		t.Errorf("with no datagrams carried, the answer is %d", code)
	}
	carried.Store(true)
	if code := associate(); code != byte(transport.DialOK) {
		t.Errorf("with datagrams carried, the answer is %d", code)
	}
}
