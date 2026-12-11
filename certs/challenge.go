// SPDX-License-Identifier: AGPL-3.0-or-later

package certs

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/crypto/acme"
)

// idPeACMEIdentifier is the extension of a tls-alpn-01 certificate (RFC
// 8737) that holds the answer.
var idPeACMEIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 31}

// answer makes the answer to chal ready, and returns how to take it away.
func answer(client *acme.Client, chal *acme.Challenge, r Request) (stop func(), err error) {
	keyAuth, err := client.HTTP01ChallengeResponse(chal.Token)
	if err != nil {
		return nil, err
	}
	switch r.Challenge {
	case Webroot:
		dir := filepath.Join(r.Webroot, ".well-known", "acme-challenge")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
		path := filepath.Join(dir, chal.Token)
		if err := os.WriteFile(path, []byte(keyAuth), 0o644); err != nil {
			return nil, err
		}
		return func() { os.Remove(path) }, nil
	case TLS:
		cert, err := alpnCert(r.Name, keyAuth)
		if err != nil {
			return nil, err
		}
		ln, err := net.Listen("tcp", r.TLSAddr)
		if err != nil {
			return nil, fmt.Errorf("%s is taken (choose the HTTP or webroot way): %w", r.TLSAddr, err)
		}
		cfg := &tls.Config{
			Certificates: []tls.Certificate{cert}, NextProtos: []string{acme.ALPNProto}, MinVersion: tls.VersionTLS12,
		}
		go serveALPN(tls.NewListener(ln, cfg))
		return func() { ln.Close() }, nil
	default:
		ln, err := net.Listen("tcp", r.HTTPAddr)
		if err != nil {
			return nil, fmt.Errorf("%s is taken (choose the webroot or TLS way): %w", r.HTTPAddr, err)
		}
		path := client.HTTP01ChallengePath(chal.Token)
		srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != path {
				http.NotFound(w, req)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			io.WriteString(w, keyAuth)
		})}
		go srv.Serve(ln)
		return func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			srv.Shutdown(ctx)
		}, nil
	}
}

// serveALPN completes the handshakes the authority makes, which are all it
// wants.
func serveALPN(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			conn.(*tls.Conn).Handshake()
		}()
	}
}

// alpnCert is the certificate of a tls-alpn-01 answer for a name or an IP
// address (RFC 8737, RFC 8738).
func alpnCert(name, keyAuth string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	sum := sha256.Sum256([]byte(keyAuth))
	value, err := asn1.Marshal(sum[:])
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "ACME challenge"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtraExtensions: []pkix.Extension{{Id: idPeACMEIdentifier, Critical: true, Value: value}},
	}
	if a, err := netip.ParseAddr(name); err == nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, a.AsSlice())
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(der) == 0 {
		return tls.Certificate{}, errors.New("no certificate")
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}
