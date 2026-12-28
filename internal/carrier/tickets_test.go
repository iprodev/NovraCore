// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// ticketsServer is a TLS server that answers a byte with a byte, and says how many bytes of
// each handshake it wrote.
func ticketsServer(t *testing.T, most ...uint16) (addr string, roots *x509.CertPool, wrote func() int, forget func()) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.StartTLS()
	cert := s.TLS.Certificates[0]
	roots = x509.NewCertPool()
	roots.AddCert(s.Certificate())
	s.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if len(most) > 0 {
		cfg.MaxVersion = most[0]
	}
	key := func(b byte) { cfg.SetSessionTicketKeys([][32]byte{{b}}) }
	key(1)
	sizes := make(chan int, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				w := &countedConn{Conn: c}
				conn := tls.Server(w, cfg)
				if conn.Handshake() != nil {
					return
				}
				b := make([]byte, 1)
				if _, err := io.ReadFull(conn, b); err != nil {
					return
				}
				sizes <- w.n
				conn.Write(b)
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return ln.Addr().String(), roots, func() int {
		select {
		case n := <-sizes:
			return n
		case <-time.After(5 * time.Second):
			t.Fatal("the server was not reached")
			return 0
		}
	}, func() { key(2) }
}

type countedConn struct {
	net.Conn
	n int
}

func (c *countedConn) Write(b []byte) (int, error) {
	c.n += len(b)
	return c.Conn.Write(b)
}

// The second connection to a place goes on with the first one's session: the server sends no
// certificate, and little in its answer. One to another place does not; a server that does
// not know the ticket any more, or that is asked by one that keeps none, makes the handshake
// as before; and one ticket goes with one connection while there are others.
func TestTicketsLeaveTheCertificateOut(t *testing.T) {
	addr, roots, wrote, forget := ticketsServer(t)
	keep := &Tickets{}
	for _, f := range []Fingerprint{FingerprintChrome, FingerprintFirefox, FingerprintSafari} {
		*keep = Tickets{}
		dial := func(at *TicketsAt) (resumed bool, size int) {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			o := Options{Fingerprint: f, Roots: roots, Tickets: at}
			conn, _, err := o.DialTLS(ctx, "example.com", []string{"http/1.1"}, func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			})
			if err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			defer conn.Close()
			// A ticket comes with what is read.
			if _, err := conn.Write([]byte{1}); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			return Resumed(conn), wrote()
		}
		resumed, whole := dial(keep.At("here"))
		if resumed || keep.Len("here") != 1 {
			t.Fatalf("%s: the first goes on with a session: %v; %d tickets kept", f, resumed, keep.Len("here"))
		}
		resumed, size := dial(keep.At("here"))
		if !resumed || size > whole-400 {
			t.Errorf("%s: the second goes on with it: %v, the server's answer %d bytes, %d at first", f, resumed, size, whole)
		}
		// The one there was went with it, and stayed as there was no other; and it was given one more.
		if n := keep.Len("here"); n != 2 {
			t.Errorf("%s: %d tickets", f, n)
		}
		if resumed, _ = dial(keep.At("here")); !resumed || keep.Len("here") != 2 {
			t.Errorf("%s: the third goes on with it: %v, and %d tickets are left", f, resumed, keep.Len("here"))
		}
		if resumed, _ = dial(keep.At("there")); resumed {
			t.Errorf("%s: one to another place goes on with it", f)
		}
		if resumed, _ = dial(nil); resumed {
			t.Errorf("%s: one that keeps none goes on with it", f)
		}
		forget()
		if resumed, size = dial(keep.At("here")); resumed || size < whole-100 {
			t.Errorf("%s: the server forgot its keys, and one goes on with it: %v, with %d bytes", f, resumed, size)
		}
		if n := keep.Len("here"); n != 1 {
			t.Errorf("%s: %d tickets, of which the new one alone is of use", f, n)
		}
		if resumed, _ = dial(keep.At("here")); !resumed {
			t.Errorf("%s: and the next does not go on with the new one", f)
		}
		addr, roots, wrote, forget = ticketsServer(t)
	}
}

// Of a handshake that was given up here, as those under way are when a way ends, nothing is
// learned: the tickets there are stay. One that the server ends, or does not answer, may have
// failed for its ticket: the next begins without.
func TestTicketsStayWhereAHandshakeWasGivenUp(t *testing.T) {
	addr, roots, wrote, _ := ticketsServer(t)
	keep := &Tickets{}
	dial := func(ctx context.Context, to string) error {
		conn, _, err := Options{Fingerprint: FingerprintChrome, Roots: roots, Tickets: keep.At("here")}.DialTLS(ctx, "example.com", []string{"http/1.1"}, func(ctx context.Context) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", to)
		})
		if err != nil {
			return err
		}
		defer conn.Close()
		conn.Write([]byte{1})
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			return err
		}
		wrote()
		return nil
	}
	fill := func() {
		t.Helper()
		*keep = Tickets{}
		for range 3 {
			if err := dial(t.Context(), addr); err != nil {
				t.Fatal(err)
			}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	came := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Read(make([]byte, 4096)) // the hello, which it does not answer
			came <- c
		}
	}()
	mute := ln.Addr().String()

	fill()
	had := keep.Len("here")
	ctx, cancel := context.WithCancel(t.Context())
	go func() { (<-came).SetDeadline(time.Now()); cancel() }()
	if err := dial(ctx, mute); err == nil {
		t.Fatal("connected to what does not answer")
	}
	if n := keep.Len("here"); had < 2 || n != had-1 {
		t.Errorf("given up: %d tickets of %d, one of which went", n, had)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := dial(ctx, mute); err == nil || keep.Len("here") != 0 {
		t.Errorf("not answered in time: %v, %d tickets", err, keep.Len("here"))
	}
	fill()
	go func() { <-came; (<-came).Close() }() // the one that was not answered, and this
	if err := dial(t.Context(), mute); err == nil || keep.Len("here") != 0 {
		t.Errorf("ended by the server: %v, %d tickets", err, keep.Len("here"))
	}
}

// A server that speaks TLS 1.2 alone gives tickets of another kind, which a browser that has
// no place for them does not say; every one connects all the same, the second time too.
func TestTicketsOfTLS12(t *testing.T) {
	addr, roots, wrote, _ := ticketsServer(t, tls.VersionTLS12)
	for _, f := range []Fingerprint{FingerprintChrome, FingerprintFirefox, FingerprintSafari} {
		keep := &Tickets{}
		for n := range 3 {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			conn, _, err := Options{Fingerprint: f, Roots: roots, Tickets: keep.At("here")}.DialTLS(ctx, "example.com", []string{"http/1.1"}, func(ctx context.Context) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			})
			cancel()
			if err != nil {
				t.Fatalf("%s, connection %d: %v", f, n+1, err)
			}
			conn.Write([]byte{1})
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatalf("%s, connection %d: %v", f, n+1, err)
			}
			t.Logf("%s, connection %d: gone on with an earlier session: %v, %d bytes", f, n+1, Resumed(conn), wrote())
			conn.Close()
		}
	}
}

// firstConn notes how long what is written on it first is.
type firstConn struct {
	net.Conn
	n int
}

func (c *firstConn) Write(b []byte) (int, error) {
	if c.n == 0 {
		c.n = len(b)
	}
	return c.Conn.Write(b)
}

// The smaller of Chrome's hellos is a packet, with a ticket too that a larger one was given,
// and so is what the server answers; the one of today is not. The other browsers' are as
// they are.
func TestSmallHello(t *testing.T) {
	addr, roots, wrote, _ := ticketsServer(t)
	const packet = 1300
	for _, f := range []Fingerprint{FingerprintChrome, FingerprintFirefox, FingerprintSafari} {
		keep := &Tickets{}
		make := func(small bool) (hello, answer int, resumed bool) {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var first *firstConn
			conn, _, err := Options{Fingerprint: f, Roots: roots, Tickets: keep.At("a"), Small: small}.DialTLS(ctx, "example.com", nil, func(ctx context.Context) (net.Conn, error) {
				c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				first = &firstConn{Conn: c}
				return first, err
			})
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.Write([]byte{1})
			if _, err := io.ReadFull(conn, []byte{0}); err != nil {
				t.Fatal(err)
			}
			return first.n, wrote(), Resumed(conn)
		}
		usual, _, _ := make(false)
		small, answer, resumed := make(true)
		if !resumed || small > packet || answer > packet {
			t.Errorf("%s: the smaller hello is %d bytes, its answer %d; gone on with: %v", f, small, answer, resumed)
		}
		if f == FingerprintChrome && usual <= packet {
			t.Errorf("the usual one is %d bytes", usual)
		}
	}
}
