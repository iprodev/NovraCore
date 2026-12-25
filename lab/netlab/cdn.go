// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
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
	// leaf is a certificate of its authority's for another name.
	leaf func(name string) (tls.Certificate, error)
}

// serve begins it, in the namespace this runs in, sv, and leaves its authority's
// certificate in work, for the client to trust.
func (f *front) serve(work string, sv *space, requests bool) (ca string, err error) {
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
	f.leaf = func(name string) (tls.Certificate, error) {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, parent, &leafKey.PublicKey, key)
		return tls.Certificate{Certificate: [][]byte{leaf, root}, PrivateKey: leafKey}, err
	}
	ca = filepath.Join(work, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0o600); err != nil {
		return "", err
	}
	cert, err := f.leaf(cdnName)
	if err != nil {
		return "", err
	}
	ln, err := net.Listen("tcp4", cdnAddr+":443")
	if err != nil {
		return "", err
	}
	dialServer := func() (to net.Conn, err error) {
		err = sv.in(func() (err error) { to, err = net.Dial("tcp4", serverAddr+":80"); return err })
		return to, err
	}
	conf := &tls.Config{NextProtos: []string{"http/1.1"}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if h.ServerName != cdnName {
			f.other.Add(1)
			return nil, nil
		}
		return &cert, nil
	}}
	if requests {
		// Requests, over HTTP/2 and HTTP/3, each passed on as it comes.
		to, _ := url.Parse("http://" + serverAddr)
		proxy := httputil.NewSingleHostReverseProxy(to)
		proxy.FlushInterval = -1
		proxy.ErrorLog = log.New(io.Discard, "", 0)
		at := proxy.Director
		proxy.Director = func(r *http.Request) {
			at(r)
			if strings.HasPrefix(r.URL.Path, requestsPath) {
				r.URL.Host = serverAddr + requestsPort
			}
		}
		proxy.Transport = &http.Transport{DialContext: func(_ context.Context, _, addr string) (to net.Conn, err error) {
			err = sv.in(func() (err error) { to, err = net.Dial("tcp4", addr); return err })
			return to, err
		}, MaxIdleConnsPerHost: 64}
		conf.NextProtos = []string{"h2", "http/1.1"}
		web := &http.Server{Handler: proxy, TLSConfig: conf, ErrorLog: log.New(io.Discard, "", 0)}
		go web.ServeTLS(ln, "", "")
		pc, err := net.ListenPacket("udp4", cdnAddr+":443")
		if err != nil {
			return "", err
		}
		over3 := &http3.Server{Handler: proxy, TLSConfig: http3.ConfigureTLSConfig(conf.Clone())}
		go over3.Serve(pc)
		return ca, nil
	}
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
				to, err := dialServer()
				if err != nil {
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
