// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// testCertificate returns a certificate for 127.0.0.1 and dns.example, and
// a pool that trusts it.
func testCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "novra test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{"dns.example"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots
}

// streamResolver is a DNS server on TCP, or TLS when given a certificate.
// It answers every query after delay, each on its own, so answers come
// back in any order.
type streamResolver struct {
	ln    net.Listener
	delay time.Duration

	// onePerConn answers a single query on each connection and closes the
	// connection when it is sent another.
	onePerConn bool
	silent     atomic.Bool
	// forge answers with a different question under the right ID.
	forge atomic.Bool

	conns   atomic.Int64
	queries atomic.Int64
	alpn    atomic.Value // string
	hello   atomic.Value // *tls.ClientHelloInfo of the last handshake

	mu   sync.Mutex
	open []net.Conn
}

func newStreamResolver(t *testing.T, cert *tls.Certificate, delay time.Duration) *streamResolver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &streamResolver{delay: delay}
	if cert != nil {
		ln = tls.NewListener(ln, &tls.Config{
			Certificates: []tls.Certificate{*cert}, NextProtos: []string{"dot"},
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				r.hello.Store(hello)
				return nil, nil
			},
		})
	}
	r.ln = ln
	go r.serve()
	t.Cleanup(func() {
		ln.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, c := range r.open {
			c.Close()
		}
	})
	return r
}

func (r *streamResolver) endpoint(scheme Scheme, host string) Endpoint {
	return Endpoint{Scheme: scheme, Addr: r.ln.Addr().(*net.TCPAddr).AddrPort(), Host: host}
}

func (r *streamResolver) serve() {
	for {
		conn, err := r.ln.Accept()
		if err != nil {
			return
		}
		r.conns.Add(1)
		r.mu.Lock()
		r.open = append(r.open, conn)
		r.mu.Unlock()
		go r.serveConn(conn)
	}
}

func (r *streamResolver) serveConn(conn net.Conn) {
	defer conn.Close()
	var writeMu sync.Mutex
	for n := 0; ; n++ {
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		if tc, ok := conn.(*tls.Conn); ok {
			r.alpn.Store(tc.ConnectionState().NegotiatedProtocol)
		}
		if r.onePerConn && n > 0 {
			return
		}
		r.queries.Add(1)
		if r.silent.Load() {
			continue
		}
		resp := answer(msg, 0)
		if r.forge.Load() {
			resp = answerOtherName(msg)
		}
		if resp == nil {
			continue
		}
		go func() {
			time.Sleep(r.delay)
			writeMu.Lock()
			defer writeMu.Unlock()
			conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(resp))))
			conn.Write(resp)
		}()
	}
}

// answerOtherName answers query with its ID but for another name.
func answerOtherName(query []byte) []byte {
	other := namedQuery("forged.t.example.com.", 0)
	return withID(answer(other, 0), binary.BigEndian.Uint16(query))
}

// namedQuery builds a TXT query for name.
func namedQuery(name string, id uint16) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
	msg, err := b.Finish()
	if err != nil {
		panic(err)
	}
	return msg
}

// exchangeMany sends n queries at once, all with the same ID but each for
// its own name, and checks that every one gets its own answer back.
func exchangeMany(t *testing.T, c Client, n int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	const id = 0x4242
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			name := fmt.Sprintf("q%d.t.example.com.", i)
			resp, rtt, err := c.Exchange(ctx, namedQuery(name, id))
			if err != nil {
				errs <- fmt.Errorf("%s: %w", name, err)
				return
			}
			got, _ := parseQuestion(resp)
			if got.name != name || got.id != id || rtt <= 0 {
				errs <- fmt.Errorf("%s: got the answer for %s with ID %#x (rtt %v)", name, got.name, got.id, rtt)
				return
			}
			errs <- nil
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
}

func TestStreamExchange(t *testing.T) {
	cert, roots := testCertificate(t)
	t.Run("tcp", func(t *testing.T) {
		r := newStreamResolver(t, nil, 20*time.Millisecond)
		c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
		defer c.Close()
		exchangeMany(t, c, 100)
		if n := r.conns.Load(); n < 2 || n > streamConns {
			t.Errorf("%d connections for 100 queries at once, want 2 to %d", n, streamConns)
		}
		// A lone query needs no more connections.
		before := r.conns.Load()
		exchangeMany(t, c, 1)
		if r.conns.Load() != before {
			t.Errorf("a single query opened another connection")
		}
	})
	t.Run("tls by address", func(t *testing.T) {
		r := newStreamResolver(t, &cert, 20*time.Millisecond)
		c := NewClient(r.endpoint(SchemeTLS, ""), Options{Roots: roots})
		defer c.Close()
		exchangeMany(t, c, 40)
		if got := r.alpn.Load(); got != "dot" {
			t.Errorf("ALPN %q, want dot", got)
		}
	})
	t.Run("tls by name", func(t *testing.T) {
		r := newStreamResolver(t, &cert, 0)
		c := NewClient(r.endpoint(SchemeTLS, "dns.example"), Options{Roots: roots})
		defer c.Close()
		exchangeMany(t, c, 5)
	})
	t.Run("tls with the wrong certificate", func(t *testing.T) {
		r := newStreamResolver(t, &cert, 0)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, e := range []struct {
			endpoint Endpoint
			roots    *x509.CertPool
		}{
			{r.endpoint(SchemeTLS, "other.example"), roots}, // not the name in the certificate
			{r.endpoint(SchemeTLS, ""), nil},                // not signed by anyone trusted
		} {
			c := NewClient(e.endpoint, Options{Roots: e.roots})
			_, _, err := c.Exchange(ctx, namedQuery("x.t.example.com.", 1))
			c.Close()
			var wrongName x509.HostnameError
			var unknown x509.UnknownAuthorityError
			if !errors.As(err, &wrongName) && !errors.As(err, &unknown) {
				t.Errorf("%s: error %v, want a certificate verification error", e.endpoint, err)
			}
		}
		if r.queries.Load() != 0 {
			t.Errorf("a query was sent to a resolver that failed verification")
		}
	})
}

func TestStreamSendsAgainOnALostConnection(t *testing.T) {
	r := newStreamResolver(t, nil, 0)
	r.onePerConn = true
	c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
	defer c.Close()
	for i := 0; i < 5; i++ {
		exchangeMany(t, c, 1)
	}
	if n := r.conns.Load(); n != 5 {
		t.Errorf("%d connections for 5 queries on a resolver that answers one per connection", n)
	}
}

func TestStreamFailures(t *testing.T) {
	query := namedQuery("x.t.example.com.", 7)

	t.Run("silent", func(t *testing.T) {
		r := newStreamResolver(t, nil, 0)
		r.silent.Store(true)
		c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, _, err := c.Exchange(ctx, query); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("error %v, want ErrNoAnswer", err)
		}
		// A connection nothing came back on is not trusted again.
		r.silent.Store(false)
		exchangeMany(t, c, 1)
		if n := r.conns.Load(); n != 2 {
			t.Errorf("%d connections, want a second one after the first stayed silent", n)
		}
	})
	t.Run("one slow answer among others", func(t *testing.T) {
		// While other answers keep arriving, a query without answer
		// costs only itself, not the connection.
		r := newStreamResolver(t, nil, 0)
		c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
		defer c.Close()
		exchangeMany(t, c, 1)
		r.silent.Store(true)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		lost := make(chan error, 1)
		go func() {
			_, _, err := c.Exchange(ctx, query)
			lost <- err
		}()
		for r.queries.Load() < 2 {
			time.Sleep(time.Millisecond)
		}
		r.silent.Store(false)
		exchangeMany(t, c, 1)
		if err := <-lost; !errors.Is(err, ErrNoAnswer) {
			t.Errorf("error %v, want ErrNoAnswer", err)
		}
		exchangeMany(t, c, 1)
		if n := r.conns.Load(); n != 1 {
			t.Errorf("%d connections, want the first one kept", n)
		}
	})
	t.Run("forged", func(t *testing.T) {
		r := newStreamResolver(t, nil, 0)
		r.forge.Store(true)
		c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, _, err := c.Exchange(ctx, query); !errors.Is(err, ErrNoAnswer) {
			t.Errorf("error %v, want ErrNoAnswer", err)
		}
	})
	t.Run("refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		e := Endpoint{Scheme: SchemeTCP, Addr: ln.Addr().(*net.TCPAddr).AddrPort()}
		ln.Close()
		c := NewClient(e, Options{})
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		start := time.Now()
		_, _, err = c.Exchange(ctx, query)
		if err == nil || errors.Is(err, ErrNoAnswer) || time.Since(start) > time.Second {
			t.Errorf("error %v after %v, want a prompt connection error", err, time.Since(start))
		}
	})
	t.Run("cancelled", func(t *testing.T) {
		r := newStreamResolver(t, nil, 0)
		r.silent.Store(true)
		c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
		defer c.Close()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		if _, _, err := c.Exchange(ctx, query); !errors.Is(err, context.Canceled) {
			t.Errorf("error %v, want context.Canceled", err)
		}
	})
	t.Run("not a query", func(t *testing.T) {
		c := NewClient(Endpoint{Scheme: SchemeTCP, Addr: closedPort}, Options{})
		defer c.Close()
		if _, _, err := c.Exchange(context.Background(), []byte{1, 2, 3}); err == nil {
			t.Error("accepted garbage")
		}
	})
}

func TestStreamCloseFailsExchangesUnderWay(t *testing.T) {
	r := newStreamResolver(t, nil, 0)
	r.silent.Store(true)
	c := NewClient(r.endpoint(SchemeTCP, ""), Options{})
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, _, err := c.Exchange(context.Background(), namedQuery(fmt.Sprintf("q%d.t.example.com.", i), 1))
			errs <- err
		}()
	}
	for r.queries.Load() < 8 {
		time.Sleep(time.Millisecond)
	}
	c.Close()
	for i := 0; i < 8; i++ {
		select {
		case err := <-errs:
			if err == nil {
				t.Error("an exchange succeeded on a silent resolver")
			}
		case <-time.After(time.Second):
			t.Fatal("exchange still waiting after Close")
		}
	}
	if _, _, err := c.Exchange(context.Background(), namedQuery("x.t.example.com.", 1)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Exchange after Close: %v", err)
	}
}

// closedPort is a loopback address nothing listens on.
var closedPort = netip.MustParseAddrPort("127.0.0.1:1")

// A pool treats a stream resolver like any other: it is used while it
// answers, and one that refuses connections is set aside.
func TestPoolOverStreams(t *testing.T) {
	good := newStreamResolver(t, nil, 5*time.Millisecond)
	refusing := Endpoint{Scheme: SchemeTCP, Addr: closedPort}
	p := testPool([]Endpoint{refusing, good.endpoint(SchemeTCP, "")}, 1)
	defer p.Close()

	answered := 0
	for i := 0; i < 40; i++ {
		if _, ok := roundTrip(t, p); ok {
			answered++
		}
	}
	if answered < 35 {
		t.Errorf("only %d of 40 queries answered", answered)
	}
	if bad := statsOf(p, refusing); bad.Answered != 0 || bad.Sent > 15 {
		t.Errorf("refusing resolver: %+v; it should hardly have been used", bad)
	}

	alone := testPool([]Endpoint{refusing}, 1)
	defer alone.Close()
	for i := 0; i < deadAfter; i++ {
		msg, _ := query(t)
		alone.WriteTo(msg, nil)
	}
	deadline := time.Now().Add(2 * time.Second)
	for statsOf(alone, refusing).Alive {
		if time.Now().After(deadline) {
			t.Fatalf("resolver still alive after %d refused connections", deadAfter)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A client can be given the way to reach its resolver, such as through a
// tunnel: the resolver is then asked over the stream it was given, with
// each of the schemes that run over a stream, whatever address it was
// called by.
func TestClientsOverAGivenStream(t *testing.T) {
	cert, roots := testCertificate(t)
	plain := newStreamResolver(t, nil, 0)
	secure := newStreamResolver(t, &cert, 0)
	web := newHTTPSResolver(t, 0)
	// The address the client is told is not one that answers: only the
	// given way leads to the resolver.
	nowhere := netip.MustParseAddrPort("192.0.2.1:1")
	for name, c := range map[string]struct {
		endpoint Endpoint
		real     netip.AddrPort
		roots    *x509.CertPool
	}{
		"tcp":   {Endpoint{Scheme: SchemeTCP, Addr: nowhere}, plain.endpoint(SchemeTCP, "").Addr, nil},
		"tls":   {Endpoint{Scheme: SchemeTLS, Addr: nowhere, Host: secure.endpoint(SchemeTLS, "dns.example").Host}, secure.endpoint(SchemeTLS, "").Addr, roots},
		"https": {func() Endpoint { e := web.endpoint("example.com", "/dns-query?key=1"); e.Addr = nowhere; return e }(), web.endpoint("example.com", "").Addr, web.roots()},
	} {
		var asked []netip.AddrPort
		var mu sync.Mutex
		client := NewClient(c.endpoint, Options{Roots: c.roots, Fingerprint: FingerprintGo, Dial: func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			asked = append(asked, addr)
			mu.Unlock()
			var d net.Dialer
			return d.DialContext(ctx, "tcp", c.real.String())
		}})
		exchangeMany(t, client, 5)
		client.Close()
		mu.Lock()
		if len(asked) == 0 || asked[0] != nowhere {
			t.Errorf("%s: the way that was given was asked for %v", name, asked)
		}
		mu.Unlock()
	}
}

// fadingResolver is a DNS server on TCP whose first connection goes dead
// after its first answer, as one does that a middlebox forgot: it takes
// queries and answers nothing, and says nothing either. The connections
// after it answer, unless the listener is closed.
type fadingResolver struct {
	ln    net.Listener
	conns atomic.Int64
	mu    sync.Mutex
	open  []net.Conn
}

func newFadingResolver(t *testing.T) *fadingResolver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &fadingResolver{ln: ln}
	t.Cleanup(func() {
		ln.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, c := range r.open {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n := r.conns.Add(1)
			r.mu.Lock()
			r.open = append(r.open, c)
			r.mu.Unlock()
			go func() {
				for answered := 0; ; answered++ {
					var size [2]byte
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					msg := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, msg); err != nil {
						return
					}
					if n == 1 && answered > 0 {
						continue // dead
					}
					resp := answer(msg, 0)
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
				}
			}()
		}
	}()
	return r
}

func (r *fadingResolver) endpoint() Endpoint {
	return Endpoint{Scheme: SchemeTCP, Addr: r.ln.Addr().(*net.TCPAddr).AddrPort()}
}

// TestALostConnectionsQueriesGoAgainAtOnce: the queries on a connection
// that went dead without a word are sent again at once, on a new
// connection, once nothing has come over it for a while: well before
// their time runs out.
func TestALostConnectionsQueriesGoAgainAtOnce(t *testing.T) {
	r := newFadingResolver(t)
	c := NewClient(r.endpoint(), Options{})
	defer c.Close()
	msg, _ := query(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	if _, _, err := c.Exchange(ctx, msg); err != nil {
		t.Fatal(err)
	}
	cancel()
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for i := 0; i < 5; i++ {
		msg, id := query(t)
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), defaultQueryTimeout)
			defer cancel()
			resp, _, err := c.Exchange(ctx, msg)
			if err == nil {
				if got, _ := parseQuestion(resp); got.id != id {
					err = fmt.Errorf("answer to %d, not %d", got.id, id)
				}
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if took := time.Since(start); took > lostAtLeast+time.Second {
		t.Errorf("the answers took %v; the dead connection was not given up after %v", took, lostAtLeast)
	}
	if n := r.conns.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
}

// TestALostConnectionsQueriesGoToAnotherService: when the resolver whose
// connection was lost cannot be reached again, its queries go at once to
// a resolver of another service.
func TestALostConnectionsQueriesGoToAnotherService(t *testing.T) {
	r := newFadingResolver(t)
	p := testPool([]Endpoint{r.endpoint()}, 1)
	p.timeout = defaultQueryTimeout
	defer p.Close()
	if _, ok := roundTrip(t, p); !ok {
		t.Fatal("no answer over the first connection")
	}
	other := newFakeResolver(t, 0)
	p.add([]Endpoint{other.addr()}, nil)
	r.ln.Close() // no connection to it any more
	fading := p.list()[0]
	start := time.Now()
	want := map[uint16]bool{}
	for i := 0; i < 5; i++ {
		msg, id := query(t)
		want[id] = true
		if err := p.send(fading, msg, false); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 4096)
	p.SetReadDeadline(time.Now().Add(defaultQueryTimeout))
	for len(want) > 0 {
		n, _, err := p.ReadFrom(buf)
		if err != nil {
			t.Fatalf("%d answers missing: %v", len(want), err)
		}
		got, _ := parseQuestion(buf[:n])
		delete(want, got.id)
	}
	if took := time.Since(start); took > lostAtLeast+time.Second {
		t.Errorf("the answers took %v", took)
	}
	if n := other.seen.Load(); n < 5 {
		t.Errorf("the other service was sent %d of them", n)
	}
}
