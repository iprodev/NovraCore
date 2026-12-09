// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// httpsResolver is a DNS over HTTPS server speaking HTTP/2. Its
// certificate is valid for example.com and 127.0.0.1.
type httpsResolver struct {
	srv    *httptest.Server
	delay  time.Duration
	status atomic.Int64 // answer with this status instead, if not 0
	silent atomic.Bool

	conns atomic.Int64
	hello atomic.Value // *tls.ClientHelloInfo of the last handshake
	// wrong collects what was not as RFC 8484 and this client promise.
	wrong atomic.Value // string
}

func newHTTPSResolver(t *testing.T, delay time.Duration) *httpsResolver {
	t.Helper()
	r := &httpsResolver{delay: delay}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.handle))
	r.srv.EnableHTTP2 = true
	r.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			r.conns.Add(1)
		}
	}
	r.srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		r.hello.Store(hello)
		return nil, nil
	}}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

func (r *httpsResolver) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(r.srv.Certificate())
	return pool
}

func (r *httpsResolver) endpoint(host, path string) Endpoint {
	return Endpoint{
		Scheme: SchemeHTTPS, Addr: r.srv.Listener.Addr().(*net.TCPAddr).AddrPort(), Host: host, Path: path,
	}
}

func (r *httpsResolver) handle(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	switch {
	case req.Method != http.MethodPost:
		r.wrong.Store("method " + req.Method)
	case req.ProtoMajor != 2:
		r.wrong.Store("protocol " + req.Proto)
	case req.URL.RequestURI() != "/dns-query?key=1":
		r.wrong.Store("path " + req.URL.RequestURI())
	case req.Header.Get("Content-Type") != dnsMessageType || req.Header.Get("Accept") != dnsMessageType:
		r.wrong.Store("media types")
	case req.Header.Get("User-Agent") != "":
		r.wrong.Store("user agent " + req.Header.Get("User-Agent"))
	case len(body) < 2 || body[0] != 0 || body[1] != 0:
		r.wrong.Store("message ID is not zero")
	}
	if status := r.status.Load(); status != 0 {
		w.WriteHeader(int(status))
		return
	}
	if r.silent.Load() {
		<-req.Context().Done()
		return
	}
	time.Sleep(r.delay)
	w.Header().Set("Content-Type", dnsMessageType)
	w.Write(answer(body, 0))
}

func TestHTTPSExchange(t *testing.T) {
	r := newHTTPSResolver(t, 20*time.Millisecond)
	for _, host := range []string{"example.com", ""} {
		c := NewClient(r.endpoint(host, "/dns-query?key=1"), Options{Roots: r.roots()})
		before := r.conns.Load()
		exchangeMany(t, c, 100)
		if n := r.conns.Load() - before; n != 1 {
			t.Errorf("host %q: %d connections for 100 queries at once, want 1", host, n)
		}
		c.Close()
	}
	if wrong := r.wrong.Load(); wrong != nil {
		t.Errorf("request: %v", wrong)
	}
}

func TestHTTPSFailures(t *testing.T) {
	r := newHTTPSResolver(t, 0)
	query := namedQuery("x.t.example.com.", 7)
	c := NewClient(r.endpoint("example.com", "/dns-query?key=1"), Options{Roots: r.roots()})
	defer c.Close()

	r.status.Store(http.StatusForbidden)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := c.Exchange(ctx, query); err == nil || errors.Is(err, ErrNoAnswer) {
		t.Errorf("HTTP 403: error %v", err)
	}
	r.status.Store(0)

	r.silent.Store(true)
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := c.Exchange(ctx, query); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("silent resolver: error %v, want ErrNoAnswer", err)
	}
	r.silent.Store(false)

	// The certificate is not valid for this name.
	other := NewClient(r.endpoint("other.example", "/dns-query?key=1"), Options{Roots: r.roots()})
	defer other.Close()
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := other.Exchange(ctx, query); err == nil || errors.Is(err, ErrNoAnswer) {
		t.Errorf("wrong name: error %v, want a certificate error", err)
	}

	// And the client still works after all that.
	exchangeMany(t, c, 3)
}
