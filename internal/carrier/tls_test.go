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
	"fmt"
	"math/big"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// isGREASE reports whether v is one of the reserved values browsers put in
// their handshakes to keep servers tolerant (RFC 8701).
func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// signature summarises what tells TLS clients apart in a ClientHello: the
// cipher suites in order and the set of extensions. Browsers shuffle the
// order of extensions, so they are sorted; GREASE values vary and are
// replaced by a mark.
func signature(hello *tls.ClientHelloInfo) string {
	var suites []uint16
	for _, s := range hello.CipherSuites {
		if isGREASE(s) {
			s = 0x0a0a
		}
		suites = append(suites, s)
	}
	var extensions []uint16
	for _, e := range hello.Extensions {
		if !isGREASE(e) {
			extensions = append(extensions, e)
		}
	}
	slices.Sort(extensions)
	return fmt.Sprintf("%x %x", suites, extensions)
}

// TestFingerprints checks that each fingerprint gets through to a TLS and
// an HTTPS resolver, offers the right protocols, and looks like itself:
// different from Go's handshake and from the others.
func TestFingerprints(t *testing.T) {
	cert, roots := testCertificate(t)
	dot := newStreamResolver(t, &cert, 0)
	doh := newHTTPSResolver(t, 0)

	seen := map[string]Fingerprint{}
	for _, f := range []Fingerprint{FingerprintGo, FingerprintChrome, FingerprintFirefox, FingerprintSafari} {
		c := NewClient(dot.endpoint(SchemeTLS, "dns.example"), Options{Roots: roots, Fingerprint: f})
		exchangeMany(t, c, 3)
		c.Close()
		overTLS := dot.hello.Load().(*tls.ClientHelloInfo)
		if !slices.Equal(overTLS.SupportedProtos, []string{"dot"}) {
			t.Errorf("%s over TLS offers %q, want only dot", f, overTLS.SupportedProtos)
		}
		if overTLS.ServerName != "dns.example" {
			t.Errorf("%s over TLS names %q", f, overTLS.ServerName)
		}

		c = NewClient(doh.endpoint("example.com", "/dns-query?key=1"), Options{Roots: doh.roots(), Fingerprint: f})
		exchangeMany(t, c, 3)
		c.Close()
		overHTTPS := doh.hello.Load().(*tls.ClientHelloInfo)
		if !slices.Equal(overHTTPS.SupportedProtos, []string{"h2", "http/1.1"}) {
			t.Errorf("%s over HTTPS offers %q, want what browsers offer", f, overHTTPS.SupportedProtos)
		}

		sig := signature(overHTTPS)
		if signature(overTLS) != sig {
			t.Errorf("%s looks different over TLS and over HTTPS", f)
		}
		if other, dup := seen[sig]; dup {
			t.Errorf("%s looks exactly like %s", f, other)
		}
		seen[sig] = f

		grease := isGREASE(overHTTPS.CipherSuites[0])
		if want := f == FingerprintChrome || f == FingerprintSafari; grease != want {
			t.Errorf("%s: GREASE in the cipher suites is %v, want %v", f, grease, want)
		}
	}
	if wrong := doh.wrong.Load(); wrong != nil {
		t.Errorf("request: %v", wrong)
	}
}

func TestParseFingerprint(t *testing.T) {
	if f, err := ParseFingerprint(""); err != nil || f != FingerprintChrome {
		t.Errorf("default fingerprint %q, %v", f, err)
	}
	for _, name := range []string{"chrome", "firefox", "safari", "go"} {
		if f, err := ParseFingerprint(name); err != nil || string(f) != name {
			t.Errorf("ParseFingerprint(%q) = %q, %v", name, f, err)
		}
	}
	for _, bad := range []string{"Chrome", "edge", "random"} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// An unknown fingerprint fails the connection rather than falling
	// back to something else.
	c := NewClient(Endpoint{Scheme: SchemeTLS, Addr: closedPort}, Options{Fingerprint: "edge"})
	defer c.Close()
	if _, _, err := c.Exchange(t.Context(), namedQuery("x.t.example.com.", 1)); err == nil {
		t.Error("connected with an unknown fingerprint")
	}
}

// A server known by its address alone, with a certificate an authority
// signed for that address: no name is sent, as a browser sends none to an
// address, and the certificate is checked against the address; another
// address fails.
func TestAnAddressCertificate(t *testing.T) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	var named atomic.Value
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			named.Store(h.ServerName)
			return nil, nil
		},
	})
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
			go func() { c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	for _, f := range []Fingerprint{FingerprintChrome, FingerprintFirefox, FingerprintGo} {
		for _, name := range []string{"127.0.0.1", "127.0.0.2"} {
			raw, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			named.Store("unseen")
			conn, _, err := Options{Roots: roots, Fingerprint: f}.HandshakeTLS(context.Background(), raw, name, nil)
			if (err == nil) != (name == "127.0.0.1") {
				t.Errorf("%s checked against %s: %v", f, name, err)
			}
			if conn != nil {
				conn.Close()
			}
			if got := named.Load(); got != "" {
				t.Errorf("%s named %q", f, got)
			}
		}
	}
}
