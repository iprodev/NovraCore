// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/iprodev/novracore/certs"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

// The files of a certificate a server makes for itself, in the
// configuration's directory.
const (
	SelfCertFile = "tls.crt"
	SelfKeyFile  = "tls.key"
)

const (
	// tlsHandshakeTimeout bounds a TLS handshake and then the first
	// message inside it.
	tlsHandshakeTimeout = 15 * time.Second
	// decoyTimeout ends a decoy connection that has been idle this long.
	decoyTimeout = 2 * time.Minute
)

// certificate is a TLS inbound's certificate, and the pin of its key that
// links carry (none for one from Let's Encrypt, whose key may change).
type certificate struct {
	config *tls.Config
	pin    []byte
	// chain is the certificate as it is now (renewed files are read
	// again): leaf first; nil for one from Let's Encrypt's own manager.
	chain func() []*x509.Certificate
	self  bool // made by the server
}

// loadCertificate gets the certificate of a TLS inbound. dir is the
// configuration's directory; state the directory where Let's Encrypt's
// certificates are kept. A certificate of the server's own is made the
// first time and kept.
func loadCertificate(in Inbound, dir, state string) (*certificate, error) {
	base := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	switch in.Certificate {
	case CertACME:
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(in.Name),
			Cache:      autocert.DirCache(filepath.Join(state, "acme")),
		}
		base.GetCertificate = m.GetCertificate
		base.NextProtos = append(base.NextProtos, acme.ALPNProto)
		return &certificate{config: base}, nil
	case "", CertSelf:
		cert, err := selfCertificate(dir, in)
		if err != nil {
			return nil, err
		}
		c, err := withCert(base, cert)
		if err == nil {
			c.self = true
		}
		return c, err
	default:
		// From files, taken again as they are renewed: by the server's
		// own renewal, or by another program's.
		r, err := certs.NewReloader(resolve(dir, in.Certificate), resolve(dir, in.CertificateKey))
		if err != nil {
			return nil, err
		}
		c, err := withCert(base, *r.Certificate())
		if err != nil {
			return nil, err
		}
		base.Certificates, base.GetCertificate = nil, r.GetCertificate
		c.chain = func() []*x509.Certificate { return parsedChain(*r.Certificate()) }
		return c, nil
	}
}

func withCert(base *tls.Config, cert tls.Certificate) (*certificate, error) {
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	base.Certificates = []tls.Certificate{cert}
	chain := parsedChain(cert)
	return &certificate{config: base, pin: pin[:], chain: func() []*x509.Certificate { return chain }}, nil
}

// parsedChain is cert's chain, parsed; what does not parse is left out.
func parsedChain(cert tls.Certificate) []*x509.Certificate {
	var out []*x509.Certificate
	for _, der := range cert.Certificate {
		if c, err := x509.ParseCertificate(der); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// The management API's own certificate and key, beside the configuration
// file, made the first time they are wanted.
const (
	APICertFile = "api.crt"
	APIKeyFile  = "api.key"
)

// CertsDir is where, beside the configuration, the certificates the server
// gets from Let's Encrypt are kept, each in a directory of its name; the
// running server renews them.
const CertsDir = "certs"

// hasCertificates reports whether dir holds certificates to renew.
func hasCertificates(dir string) bool {
	list, err := certs.List(dir)
	return err == nil && len(list) > 0
}

// APITLS is the TLS configuration of the management API, and its pin: of its
// certificate from files (taken again as they are renewed), or of the one
// the server made for itself.
func APITLS(dir string, a *API) (*tls.Config, string, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if a != nil && a.Certificate != "" {
		r, err := certs.NewReloader(resolve(dir, a.Certificate), resolve(dir, a.CertificateKey))
		if err != nil {
			return nil, "", err
		}
		pin := sha256.Sum256(r.Certificate().Leaf.RawSubjectPublicKeyInfo)
		cfg.GetCertificate = r.GetCertificate
		return cfg, hex.EncodeToString(pin[:]), nil
	}
	cert, pin, err := APICertificate(dir)
	if err != nil {
		return nil, "", err
	}
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, pin, nil
}

// APICertificate reads the management API's certificate from dir, or makes
// it, and returns it with its pin: the SHA-256 of its public key (its
// SubjectPublicKeyInfo), in hex, which a panel checks it by.
func APICertificate(dir string) (tls.Certificate, string, error) {
	certFile, keyFile := filepath.Join(dir, APICertFile), filepath.Join(dir, APIKeyFile)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if errors.Is(err, os.ErrNotExist) {
		var certPEM, keyPEM []byte
		if certPEM, keyPEM, err = MakeSelfCertificate("novra-api", time.Now()); err != nil {
			return tls.Certificate{}, "", err
		}
		err = writeNew(keyFile, keyPEM)
		if err == nil {
			err = writeNew(certFile, certPEM)
		}
		switch {
		case err == nil:
			cert, err = tls.X509KeyPair(certPEM, keyPEM)
		case errors.Is(err, os.ErrExist):
			// Made meanwhile, by the server or its command: that one.
			for range 50 {
				if cert, err = tls.LoadX509KeyPair(certFile, keyFile); err == nil {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
		}
	}
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, "", err
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return cert, hex.EncodeToString(pin[:]), nil
}

// selfCertificate reads the certificate the server made for itself, or
// makes it: an ECDSA P-256 key and a certificate for the inbound's name
// (or address), good for ten years.
func selfCertificate(dir string, in Inbound) (tls.Certificate, error) {
	certFile, keyFile := filepath.Join(dir, SelfCertFile), filepath.Join(dir, SelfKeyFile)
	if cert, err := tls.LoadX509KeyPair(certFile, keyFile); err == nil {
		return cert, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, err
	}
	certPEM, keyPEM, err := MakeSelfCertificate(in.Name, time.Now())
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writeNew(keyFile, keyPEM); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeNew(certFile, certPEM); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// writeNew writes a file that must not be there yet, for its owner alone.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// MakeSelfCertificate makes a certificate for name (none if empty) and its
// key, in PEM.
func MakeSelfCertificate(name string, now time.Time) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if name != "" {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// tlsInbound serves sessions inside TLS on one listener, and gives every
// connection that is not a user's handshake to the decoy.
type tlsInbound struct {
	config  *tls.Config
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	decoy   string // a web server's address; the cover if empty
	cover   http.Handler
	log     *slog.Logger
}

func (t *tlsInbound) serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			t.conn(ctx, c)
		}()
	}
}

func (t *tlsInbound) conn(ctx context.Context, raw net.Conn) {
	defer raw.Close()
	conn := tls.Server(raw, t.config)
	conn.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	if err := conn.HandshakeContext(ctx); err != nil {
		t.log.Debug("TLS handshake", "err", err)
		return
	}
	if conn.ConnectionState().NegotiatedProtocol == acme.ALPNProto {
		return // Let's Encrypt checking the name: the handshake was all
	}
	rec := &recording{Conn: conn}
	secured, err := session.Handshake(rec, t.session)
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			t.log.Debug("refused", "reason", refused.Reason)
			return
		}
		if len(rec.read) == 0 {
			return // nothing came: nothing to answer
		}
		conn.SetDeadline(time.Time{})
		t.toDecoy(ctx, conn, rec.read)
		return
	}
	conn.SetDeadline(time.Time{})
	rec.stop()
	session.Run(ctx, secured, t.session, t.handle)
}

// toDecoy gives a connection, and what was read from it, to the decoy.
func (t *tlsInbound) toDecoy(ctx context.Context, conn net.Conn, read []byte) {
	front := &prefixed{Conn: conn, r: io.MultiReader(bytes.NewReader(read), conn)}
	if t.decoy == "" {
		serveHTTPOn(front, t.cover)
		return
	}
	d := net.Dialer{Timeout: 10 * time.Second}
	back, err := d.DialContext(ctx, "tcp", t.decoy)
	if err != nil {
		t.log.Warn("the decoy does not answer", "decoy", t.decoy, "err", err)
		return
	}
	defer back.Close()
	transport.Join(ctx, front, idle{back, decoyTimeout})
}

// recording keeps what is read through it until stopped.
type recording struct {
	net.Conn
	read    []byte
	stopped bool
}

func (r *recording) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	if !r.stopped {
		r.read = append(r.read, p[:n]...)
	}
	return n, err
}

func (r *recording) stop() { r.stopped, r.read = true, nil }

// prefixed is a connection whose reads come from r.
type prefixed struct {
	net.Conn
	r io.Reader
}

func (p *prefixed) Read(b []byte) (int, error) { return p.r.Read(b) }

// idle ends a connection that has been quiet for d.
type idle struct {
	net.Conn
	d time.Duration
}

func (c idle) Read(b []byte) (int, error) {
	c.Conn.SetReadDeadline(time.Now().Add(c.d))
	return c.Conn.Read(b)
}

// page is what the server shows to whoever is not a user, when no decoy
// is named: an ordinary site, still being made.
const page = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Welcome</title></head>
<body style="font-family: sans-serif; max-width: 40em; margin: 4em auto; padding: 0 1em; color: #333">
<h1>Welcome</h1>
<p>This site is being built. Please come back later.</p>
</body>
</html>
`

// servePageHTTP answers with the page, or that there is nothing else.
func servePageHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodHead {
		return
	}
	io.WriteString(w, page)
}

// serveHTTPOn answers HTTP/1.1 on one connection with h: the cover, or
// the page if h is nil.
func serveHTTPOn(conn net.Conn, h http.Handler) {
	if h == nil {
		h = http.HandlerFunc(servePageHTTP)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       30 * time.Second,
		ErrorLog:          nil,
	}
	srv.SetKeepAlivesEnabled(true)
	ln := &oneConn{conn: conn, closed: make(chan struct{})}
	srv.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed || s == http.StateHijacked {
			ln.Close()
		}
	}
	srv.Serve(ln)
}

// oneConn is a listener that gives out one connection and then waits
// until it is closed.
type oneConn struct {
	mu     sync.Mutex
	conn   net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.conn
	l.conn = nil
	l.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConn) Addr() net.Addr { return dummyAddr{} }

type dummyAddr struct{}

func (dummyAddr) Network() string { return "tcp" }
func (dummyAddr) String() string  { return "decoy" }

// listenTLS opens a TLS inbound's listener.
func listenTLS(in Inbound) (net.Listener, error) {
	ln, err := net.Listen("tcp", in.listen())
	if err != nil {
		return nil, fmt.Errorf("tls inbound: %w", err)
	}
	return ln, nil
}
