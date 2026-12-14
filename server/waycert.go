// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/iprodev/novracore/certs"
)

// A way's certificate, from the panel or the command line: the server's own
// (pinned in the links), one from Let's Encrypt for the server's name or
// its address, or one of the owner's, given as its PEM text. A certificate
// an authority signed for the way's name, or for its address where it has
// no name, is not pinned: clients check it as a browser does, and the
// app's browser engine (Cronet) can carry the way.

// Ways of setting a way's certificate (CertRequest.Use).
const (
	UseSelf        = "self"
	UseFiles       = "files"
	UseLetsEncrypt = "letsencrypt"
)

// CertRequest sets the certificate a way answers with.
type CertRequest struct {
	// Use is UseSelf, UseFiles or UseLetsEncrypt.
	Use string `json:"use"`
	// Certificate and Key are the PEM text of a certificate chain (the
	// leaf first) and its key, for UseFiles.
	Certificate string `json:"certificate,omitempty"`
	Key         string `json:"key,omitempty"`
	// Name is what Let's Encrypt signs for, a name or an IP address: the
	// way's name, else the address clients reach it at, if empty.
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
	// All sets it on every way that takes a certificate, not this one
	// alone.
	All bool `json:"all,omitempty"`
}

// WayCert is what a way's certificate is.
type WayCert struct {
	// Source is "self", "letsencrypt" (got by the server, renewed by it),
	// "acme" (the older way, for a name) or "file".
	Source string `json:"source"`
	// Names are the names and addresses it is for.
	Names    []string  `json:"names,omitempty"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	// For is what clients check it against: the way's name, else the
	// address they reach it at (an IP: no name is sent in the handshake).
	For string `json:"for,omitempty"`
	// Fits: it is for that name or address. Trusted: an authority that
	// browsers trust signed it for it, so links do not pin it.
	Fits    bool `json:"fits"`
	Trusted bool `json:"trusted"`
	// Fingerprint is the SHA-256 of the certificate, in hex: which one it
	// is, for whoever gave it (a panel giving its own) to know it again.
	Fingerprint string `json:"fingerprint,omitempty"`
}

// certFor is what clients check a way's certificate against: its name, or
// the host of the address they reach it at.
func (in Inbound) certCheckedFor() string {
	if in.Name != "" {
		return in.Name
	}
	if a, err := in.address(); err == nil {
		return a.Host()
	}
	return ""
}

// sendsName says whether clients send a name in the handshake (SNI): not
// when the way has no name and is reached at an IP address.
func (in Inbound) sendsName() bool {
	if in.Type == InboundReality || in.Name != "" || in.Host != "" {
		return true
	}
	a, err := in.address()
	if err != nil {
		return true
	}
	_, isIP := a.IP()
	return !isIP
}

// trustedFor says whether an authority browsers trust signed chain (leaf
// first) for name, a name or an IP address, now.
func trustedFor(chain []*x509.Certificate, name string, now time.Time) bool {
	if len(chain) == 0 || name == "" {
		return false
	}
	roots, err := systemRoots()
	if err != nil {
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err = chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: name, CurrentTime: now})
	return err == nil
}

// systemRoots are the authorities browsers trust, as this machine knows
// them; tests give their own.
var systemRoots = x509.SystemCertPool

// wayCert says what a way's certificate is; nil for a way without one.
func (s *Server) wayCert(in Inbound) *WayCert {
	if !in.hasCertificate() {
		return nil
	}
	v := &WayCert{For: in.certCheckedFor()}
	switch in.Certificate {
	case "", CertSelf:
		v.Source = CertSelf
	case CertACME:
		v.Source, v.Trusted, v.Fits = CertACME, true, true
		v.Names = []string{in.Name}
		return v
	default:
		v.Source = "file"
		if strings.HasPrefix(filepath.Clean(resolve(s.dir, in.Certificate)), filepath.Join(s.dir, CertsDir)+string(filepath.Separator)) {
			v.Source = UseLetsEncrypt
		}
	}
	c, err := s.certFor(in)
	if err != nil || c.chain == nil {
		return v
	}
	chain := c.chain()
	if len(chain) == 0 {
		return v
	}
	leaf := chain[0]
	v.Names = append(slices.Clone(leaf.DNSNames), ipStrings(leaf.IPAddresses)...)
	v.Issuer, v.NotAfter = leaf.Issuer.CommonName, leaf.NotAfter
	sum := sha256.Sum256(leaf.Raw)
	v.Fingerprint = hex.EncodeToString(sum[:])
	v.Fits = v.For != "" && leaf.VerifyHostname(v.For) == nil
	v.Trusted = !c.self && trustedFor(chain, v.For, time.Now())
	return v
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

// takesCertificate says whether a way answers with a certificate that can
// be set: TLS, QUIC, XHTTP to the server itself, and CDN and XHTTP ways
// that have one of their own towards the CDN.
func (in Inbound) takesCertificate() bool {
	switch in.Type {
	case InboundTLS, InboundQUIC:
		return true
	case InboundXHTTP:
		return !in.Plain
	case InboundCDN:
		return true
	}
	return false
}

// OwnCertsDir is where, beside the configuration, certificates the owner
// gives are kept, each in a directory of its own.
const OwnCertsDir = "own-certs"

// SetWayCertificate sets the certificate way n answers with (or every
// way's that takes one), and returns the ways as they are then. Let's
// Encrypt is asked for one at once; the server renews it.
func (s *Server) SetWayCertificate(ctx context.Context, n int, req CertRequest) ([]WayView, error) {
	f := s.File()
	i, err := s.wayAt(f, n)
	if err != nil {
		return nil, err
	}
	in := f.Inbounds[i]
	if !in.takesCertificate() {
		return nil, badRequest("a %s way has no certificate of its own", in.Type)
	}
	var certFile, keyFile string
	switch req.Use {
	case UseSelf:
	case UseFiles:
		certFile, keyFile, err = s.keepOwnCertificate(req.Certificate, req.Key)
		if err != nil {
			return nil, err
		}
	case UseLetsEncrypt:
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = in.certCheckedFor()
		}
		c, err := s.letsEncrypt(ctx, name, req.Email)
		if err != nil {
			return nil, err
		}
		certFile, keyFile = c.CertFile, c.KeyFile
	default:
		return nil, badRequest("use: %q is not %s, %s or %s", req.Use, UseSelf, UseFiles, UseLetsEncrypt)
	}
	var before []Inbound
	f, err = s.change(func(f *File) error {
		before = slices.Clone(f.Inbounds)
		for j := range f.Inbounds {
			w := &f.Inbounds[j]
			if j != i && (!req.All || !w.takesCertificate()) {
				continue
			}
			if w.Type == InboundCDN || w.Type == InboundXHTTP && w.Host != "" {
				if j != i && w.Certificate == "" {
					continue // plain HTTP from the CDN stays so
				}
			}
			w.Certificate, w.CertificateKey = certFile, keyFile
			if err := w.validate(); err != nil {
				return badRequest("way %d: %v", j+1, err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for j, w := range f.Inbounds {
		if j != i && !req.All {
			continue
		}
		if err := s.failedToStart(w); err != nil {
			s.change(func(f *File) error {
				f.Inbounds = before
				return nil
			})
			return nil, err
		}
	}
	s.log.Info("a way's certificate was set", "way", n, "use", req.Use, "all", req.All)
	return s.Ways(), nil
}

// keepOwnCertificate checks a certificate and its key given as PEM text,
// and keeps them beside the configuration, returning their files.
func (s *Server) keepOwnCertificate(certPEM, keyPEM string) (string, string, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return "", "", badRequest("the certificate and its key do not go together: %v", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return "", "", badRequest("the certificate: %v", err)
	}
	if now := time.Now(); now.After(leaf.NotAfter) {
		return "", "", badRequest("the certificate ended on %s", leaf.NotAfter.Format(time.DateOnly))
	}
	sum := sha256.Sum256(leaf.Raw)
	dir := filepath.Join(s.dir, OwnCertsDir, hex.EncodeToString(sum[:6]))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	certFile, keyFile := filepath.Join(dir, certs.CertFile), filepath.Join(dir, certs.KeyFile)
	if err := writeFileAtomic(certFile, []byte(strings.TrimSpace(certPEM)+"\n"), 0o644); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(keyFile, []byte(strings.TrimSpace(keyPEM)+"\n"), 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func writeFileAtomic(name string, b []byte, mode os.FileMode) error {
	tmp := name + ".new"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, name)
}

// AcmeWebroot is where, beside the configuration, Let's Encrypt's HTTP
// challenges are kept when one of the server's own ways listens on port
// 80: that way answers them.
const AcmeWebroot = "acme-webroot"

// letsEncrypt asks Let's Encrypt for a certificate for name (a name or an
// IP address), over port 80: answered by the server's own way there if it
// has one, by a server of its own for the moment if the port is free, or
// else over 443 if that is free.
func (s *Server) letsEncrypt(ctx context.Context, name, email string) (certs.Certificate, error) {
	if name == "" {
		return certs.Certificate{}, badRequest("the name or address to ask Let's Encrypt for is not known: give it")
	}
	r := certs.Request{Name: name, Email: email, CA: s.acmeCA}
	httpPort, tlsPort := 80, 443
	if len(s.acmePorts) == 2 {
		httpPort, tlsPort = s.acmePorts[0], s.acmePorts[1]
	}
	switch {
	case s.servesPlainHTTPOn(httpPort):
		r.Challenge, r.Webroot = certs.Webroot, filepath.Join(s.dir, AcmeWebroot)
	case PortFree("tcp", fmt.Sprintf(":%d", httpPort)):
		r.Challenge, r.HTTPAddr = certs.HTTP, fmt.Sprintf(":%d", httpPort)
	case PortFree("tcp", fmt.Sprintf(":%d", tlsPort)):
		r.Challenge, r.TLSAddr = certs.TLS, fmt.Sprintf(":%d", tlsPort)
	default:
		return certs.Certificate{}, badRequest("Let's Encrypt checks the machine on port 80 or 443, and other programs hold both")
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	c, err := certs.Obtain(ctx, filepath.Join(s.dir, CertsDir), r, s.acmeOptions)
	if err != nil {
		return certs.Certificate{}, &apiError{http.StatusBadGateway, "Let's Encrypt: " + err.Error(), errCertificate}
	}
	return c, nil
}

// errCertificate is a certificate that could not be had.
var errCertificate = errors.New("the certificate could not be had")

// servesPlainHTTPOn says whether one of the server's own ways, on, listens
// on port for plain HTTP, so that it can answer Let's Encrypt's challenge.
func (s *Server) servesPlainHTTPOn(port int) bool {
	for _, in := range s.File().Inbounds {
		if in.Disabled {
			continue
		}
		plain := in.Type == InboundXHTTP && (in.Plain || in.Host != "" && in.Certificate == "") ||
			in.Type == InboundCDN && in.Certificate == ""
		if !plain {
			continue
		}
		if _, p, err := net.SplitHostPort(in.listen()); err == nil && p == fmt.Sprint(port) {
			return true
		}
	}
	return false
}

// withACME answers Let's Encrypt's HTTP challenges from webroot, and hands
// every other request to next.
func withACME(webroot string, next http.Handler) http.Handler {
	if webroot == "" {
		return next
	}
	const prefix = "/.well-known/acme-challenge/"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, prefix) {
			token := path.Base(r.URL.Path)
			if token != "" && token != "." && token != "/" && !strings.ContainsAny(token, `/\`) {
				if b, err := os.ReadFile(filepath.Join(webroot, ".well-known", "acme-challenge", token)); err == nil {
					w.Header().Set("Content-Type", "text/plain")
					w.Write(b)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}
