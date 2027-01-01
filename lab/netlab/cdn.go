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
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// A CDN of the lab's own: it ends TLS for cdnName at an address beside the
// server's, and passes on what comes to the server's port 80, as a CDN in its
// "flexible" mode does. One that is asked for another name says so and ends it.
const cdnAddr = "203.0.113.3"

// cdnName is the name it serves the server under.
var cdnName = "cdn.lab.test"

// chainBytes is how long its certificates are together at the least: a real CDN's take
// three packets or four.
var chainBytes int

// ownChain is how long those of the server's own way over TLS are, signed by the same
// authority; 0 for one that the server makes itself, as it does if it is given none.
var ownChain int

// ownFiles are where they are kept, and their key.
func ownFiles(work string) (cert, key string) {
	return filepath.Join(work, "own.pem"), filepath.Join(work, "own.key")
}

func writeOwn(work string, make func() (tls.Certificate, error)) error {
	c, err := make()
	if err != nil {
		return err
	}
	var chain []byte
	for _, b := range c.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	}
	k, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return err
	}
	cert, key := ownFiles(work)
	if err := os.WriteFile(cert, chain, 0o600); err != nil {
		return err
	}
	return os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), 0o600)
}

// cdns are all the addresses it has, cdnAddr the first, each in a network of its own.
var cdns = []string{cdnAddr}

// moreCDNs has it answer at n addresses.
func moreCDNs(n int) {
	for i := 1; i < n; i++ {
		cdns = append(cdns, fmt.Sprintf("198.18.%d.3", i))
	}
}

func isCDN(addr string) bool { return slices.Contains(cdns, addr) }

// cdnHas are names of others' that it has too, and cdnRefuses, at how many of its addresses, after the
// first, it does not have the server's: it answers there, and says so.
var (
	cdnHas     []string
	cdnRefuses int
)

func refusedAt(a net.Addr) bool {
	i := slices.Index(cdns, a.(*net.TCPAddr).IP.String())
	return i > 0 && i <= cdnRefuses
}

// several is one listener for some.
type several struct {
	net.Listener
	came chan net.Conn
}

func (s *several) from(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		s.came <- c
	}
}

func (s *several) Accept() (net.Conn, error) { return <-s.came, nil }

type front struct {
	made, other atomic.Int64 // connections for its name, and for others
	// leaf is a certificate of its authority's for another name, and for addresses, its chain
	// so long at the least.
	leaf func(name string, least int, ips ...string) (tls.Certificate, error)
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
	leafOf := func(name string, least int, ips ...string) (tls.Certificate, error) {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		of := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		for _, a := range ips {
			of.IPAddresses = append(of.IPAddresses, net.ParseIP(a))
		}
		leaf, err := x509.CreateCertificate(rand.Reader, of, parent, &leafKey.PublicKey, key)
		if more := least - len(leaf) - len(root); err == nil && more > 0 {
			fill := make([]byte, more)
			rand.Read(fill)
			of.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Value: fill}}
			leaf, err = x509.CreateCertificate(rand.Reader, of, parent, &leafKey.PublicKey, key)
		}
		return tls.Certificate{Certificate: [][]byte{leaf, root}, PrivateKey: leafKey}, err
	}
	f.leaf = leafOf
	if ownChain > 0 {
		if err := writeOwn(work, func() (tls.Certificate, error) { return leafOf("lab.test", ownChain) }); err != nil {
			return "", err
		}
	}
	ca = filepath.Join(work, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root}), 0o600); err != nil {
		return "", err
	}
	cert, err := f.leaf(cdnName, chainBytes)
	if err != nil {
		return "", err
	}
	// All of its addresses, but not those of others.
	all, err := net.Listen("tcp4", cdnAddr+":443")
	if err != nil {
		return "", err
	}
	ln := &several{Listener: all, came: make(chan net.Conn)}
	go ln.from(all)
	for _, a := range cdns[1:] {
		more, err := net.Listen("tcp4", a+":443")
		if err != nil {
			return "", err
		}
		go ln.from(more)
	}
	dialServer := func() (to net.Conn, err error) {
		err = sv.in(func() (err error) { to, err = net.Dial("tcp4", serverAddr+":80"); return err })
		return to, err
	}
	others := map[string]*tls.Certificate{}
	for _, name := range cdnHas {
		c, err := f.leaf(name, chainBytes)
		if err != nil {
			return "", err
		}
		others[name] = &c
	}
	conf := &tls.Config{NextProtos: []string{"http/1.1"}, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if c := others[h.ServerName]; c != nil {
			f.other.Add(1)
			return c, nil
		}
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
				if c.ConnectionState().ServerName != cdnName || refusedAt(raw.LocalAddr()) {
					if _, err := c.Read(make([]byte, 4096)); err == nil {
						io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					}
					c.Close()
					return
				}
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
