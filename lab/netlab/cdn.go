// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"
)

// A CDN of the lab's own: it ends TLS for cdnName at an address beside the
// server's, and passes on what comes to the server's port 80, as a CDN in its
// "flexible" mode does. One that is asked for another name says so and ends it.
const (
	cdnAddr = "203.0.113.3"
	cdnName = "cdn.lab.test"
)

type front struct {
	made, other atomic.Int64 // connections for its name, and for others
}

// serve begins it, in the namespace this runs in, sv, and leaves its authority's
// certificate in work, for the client to trust.
func (f *front) serve(work string, sv *space) (ca string, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	parent := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "the lab"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root, err := x509.CreateCertificate(rand.Reader, parent, parent, &key.PublicKey, key)
	if err != nil {
		return "", err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", err
	}
	leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: cdnName}, DNSNames: []string{cdnName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, parent, &leafKey.PublicKey, key)
	if err != nil {
		return "", err
	}
	ca = filepath.Join(work, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0o600); err != nil {
		return "", err
	}
	cert := tls.Certificate{Certificate: [][]byte{leaf, root}, PrivateKey: leafKey}
	ln, err := net.Listen("tcp4", cdnAddr+":443")
	if err != nil {
		return "", err
	}
	conf := &tls.Config{NextProtos: []string{"http/1.1"}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != cdnName {
			f.other.Add(1)
			return nil, nil
		}
		return &cert, nil
	}}
	go func() {
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				c := tls.Server(raw, conf)
				raw.SetDeadline(time.Now().Add(20 * time.Second))
				if c.Handshake() != nil {
					return
				}
				raw.SetDeadline(time.Time{})
				f.made.Add(1)
				var to net.Conn
				if sv.in(func() (err error) { to, err = net.Dial("tcp4", serverAddr+":80"); return err }) != nil {
					return
				}
				defer to.Close()
				go func() { io.Copy(to, c); to.(*net.TCPConn).CloseWrite() }()
				io.Copy(c, to)
			}()
		}
	}()
	return ca, nil
}
