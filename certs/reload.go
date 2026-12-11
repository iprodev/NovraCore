// SPDX-License-Identifier: AGPL-3.0-or-later

package certs

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"sync"
	"time"
)

// reloadEvery is how often a Reloader looks whether its files changed.
const reloadEvery = 30 * time.Second

// Reloader serves a certificate from its files, and takes it again when they
// change: as they are renewed, here or by another program (certbot,
// acme.sh).
type Reloader struct {
	certFile, keyFile string

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   time.Time
	checked time.Time
}

// NewReloader reads the certificate in certFile and its key in keyFile.
func NewReloader(certFile, keyFile string) (*Reloader, error) {
	r := &Reloader{certFile: certFile, keyFile: keyFile}
	if err := r.load(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Reloader) stampOf() time.Time {
	var t time.Time
	for _, p := range []string{r.certFile, r.keyFile} {
		if fi, err := os.Stat(p); err == nil && fi.ModTime().After(t) {
			t = fi.ModTime()
		}
	}
	return t
}

func (r *Reloader) load() error {
	stamp := r.stampOf()
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		return err
	}
	if cert.Leaf == nil {
		if cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return err
		}
	}
	r.cert, r.stamp = &cert, stamp
	return nil
}

// Certificate is the certificate as it is now.
func (r *Reloader) Certificate() *tls.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := time.Now(); now.Sub(r.checked) >= reloadEvery {
		r.checked = now
		if s := r.stampOf(); !s.Equal(r.stamp) {
			// A half-written pair is not taken; the old one serves
			// until the next look.
			r.load()
		}
	}
	return r.cert
}

// GetCertificate is for tls.Config.
func (r *Reloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return r.Certificate(), nil
}
