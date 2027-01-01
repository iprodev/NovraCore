// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"
)

// A hello to be seen is one a server reads the name from, no longer than it may
// be, and another each time.
func TestHelloFor(t *testing.T) {
	for _, tc := range []struct{ most, least int }{{1400, 500}, {520, 500}, {400, 250}} {
		b, err := HelloFor("www.example.test", tc.most)
		if err != nil || len(b) > tc.most || len(b) < tc.least {
			t.Errorf("of at most %d bytes: %d, %v", tc.most, len(b), err)
			continue
		}
		read := ""
		near, far := net.Pipe()
		go func() { near.Write(b); io.Copy(io.Discard, near) }()
		far.SetDeadline(time.Now().Add(5 * time.Second))
		seen := errors.New("seen")
		err = tls.Server(far, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			read = h.ServerName
			return nil, seen
		}}).Handshake()
		if !errors.Is(err, seen) || read != "www.example.test" {
			t.Errorf("of at most %d bytes: a server reads %q, %v", tc.most, read, err)
		}
		near.Close()
		if again, _ := HelloFor("www.example.test", tc.most); bytes.Equal(again, b) {
			t.Error("the same twice")
		}
	}
	if b, err := HelloFor("www.example.test", 100); err == nil {
		t.Errorf("%d bytes where 100 are allowed", len(b))
	}
}

// firstSaid is a connection that keeps the first that is written on it.
type firstSaid struct {
	net.Conn
	first []byte
}

func (c *firstSaid) Write(b []byte) (int, error) {
	if c.first == nil {
		c.first = bytes.Clone(b)
	}
	return c.Conn.Write(b)
}

// Go's own handshake of TLS 1.2, made longer for a decoy to be seen in its place, or with one in
// it, is what it is otherwise, and a server takes it.
func TestGosOwnHandshakeMadeLonger(t *testing.T) {
	cert, roots := testCertificate(t)
	name := cert.Leaf
	if name == nil {
		name, _ = x509.ParseCertificate(cert.Certificate[0])
	}
	host := "127.0.0.1"
	if len(name.DNSNames) > 0 {
		host = name.DNSNames[0]
	}
	decoy, err := HelloFor("www.example.test", 600)
	if err != nil {
		t.Fatal(err)
	}
	type said struct {
		suites  []uint16
		schemes []tls.SignatureScheme
		curves  []tls.CurveID
		names   []string
	}
	var as said
	for i, o := range []Options{{}, {Least: 600}, {Inside: decoy}} {
		o.Fingerprint, o.Before13, o.Roots = FingerprintGo, true, roots
		near, far := net.Pipe()
		var is said
		served := make(chan error, 1)
		go func() {
			s := tls.Server(far, &tls.Config{Certificates: []tls.Certificate{cert}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
				is = said{h.CipherSuites, h.SignatureSchemes, slices.Sorted(slices.Values(h.SupportedCurves)), append([]string{h.ServerName}, h.SupportedProtos...)}
				if !slices.Equal(h.SupportedVersions, []uint16{tls.VersionTLS12}) {
					t.Errorf("%d: of versions %x", i, h.SupportedVersions)
				}
				return nil, nil
			}})
			s.SetDeadline(time.Now().Add(10 * time.Second))
			_, err := io.CopyN(s, s, 5)
			served <- err
		}()
		c := &firstSaid{Conn: near}
		conn, _, err := o.HandshakeTLS(t.Context(), c, host, []string{})
		if err != nil {
			t.Fatalf("%d: %v", i, err)
		}
		go conn.Write([]byte("hello"))
		b := make([]byte, 5)
		if _, err := io.ReadFull(conn, b); err != nil || string(b) != "hello" {
			t.Errorf("%d: %q, %v", i, b, err)
		}
		if err := <-served; err != nil {
			t.Errorf("%d: the server: %v", i, err)
		}
		if i == 0 {
			as = is
		} else if !reflect.DeepEqual(is, as) {
			t.Errorf("%d: %+v is asked for, and by itself %+v", i, is, as)
		}
		if n := len(c.first); n < o.Least || i == 0 && n > 300 || bytes.Contains(c.first, decoy) != (i == 2) {
			t.Errorf("%d: %d bytes", i, n)
		}
		near.Close()
	}
}
