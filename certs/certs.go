// SPDX-License-Identifier: AGPL-3.0-or-later

// Package certs gets certificates from Let's Encrypt (or another ACME
// authority) for a server's name or its IP address, keeps them in files,
// renews them before they end, and serves them as they change.
//
// A name is proven by HTTP (http-01), on a server of the package's own at
// port 80 or through the website's own files (webroot), or by TLS
// (tls-alpn-01) on a server of its own at port 443. Let's Encrypt gives
// certificates for IP addresses with its short-lived profile, of about
// six days; they are renewed when a third of their life is left.
package certs

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// Authorities.
const (
	LetsEncrypt        = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// Ways a name is proven.
const (
	// HTTP answers the authority on a server of the package's own, at
	// HTTPAddr (port 80).
	HTTP = "http"
	// Webroot puts the answer among the files of a website already on
	// port 80, under Webroot/.well-known/acme-challenge/.
	Webroot = "webroot"
	// TLS answers on a server of the package's own at TLSAddr (port 443).
	TLS = "tls"
)

// ShortLived is Let's Encrypt's profile of certificates of about six
// days, the one it gives for IP addresses.
const ShortLived = "shortlived"

// Files in a certificate's directory.
const (
	CertFile    = "cert.pem" // the certificate and the authority's chain
	KeyFile     = "key.pem"
	RequestFile = "request.json" // how it was got, to renew it the same way
	AccountFile = "account.key"  // beside the certificates' directories
)

// Request is a certificate to get.
type Request struct {
	// Name is a domain name or an IP address.
	Name string `json:"name"`
	// Email is where the authority may write about the certificate;
	// none if empty.
	Email string `json:"email,omitempty"`
	// Challenge is HTTP (the default), Webroot or TLS.
	Challenge string `json:"challenge,omitempty"`
	// Webroot is the website's directory, for Webroot.
	Webroot string `json:"webroot,omitempty"`
	// HTTPAddr and TLSAddr are where the package's own servers listen
	// for HTTP and TLS: ":80" and ":443" unless given.
	HTTPAddr string `json:"http_addr,omitempty"`
	TLSAddr  string `json:"tls_addr,omitempty"`
	// CA is the authority's directory: Let's Encrypt unless given.
	CA string `json:"ca,omitempty"`
	// Profile is the authority's profile: ShortLived for an IP address
	// unless given, none for a name.
	Profile string `json:"profile,omitempty"`
}

// Certificate is a certificate in its files.
type Certificate struct {
	Name     string
	Dir      string
	CertFile string
	KeyFile  string
	NotAfter time.Time
	// Renew is when it is due to be renewed.
	Renew time.Time
}

// Options are what tests and other authorities need.
type Options struct {
	// HTTPClient talks to the authority; a plain one if nil.
	HTTPClient *http.Client
	// Now is the time; time.Now if nil.
	Now func() time.Time
	// LocalAddresses lets a certificate be asked for a loopback or
	// private address, which no public authority reaches: for tests.
	LocalAddresses bool
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// isIP reports whether name is an IP address.
func isIP(name string) bool {
	_, err := netip.ParseAddr(name)
	return err == nil
}

// Check checks a request, and fills in what it leaves to the defaults.
func (r *Request) Check() error {
	r.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Name)), ".")
	if r.Name == "" {
		return errors.New("certs: the name or IP address is missing")
	}
	if a, err := netip.ParseAddr(r.Name); err == nil {
		r.Name = a.Unmap().String()
	} else if strings.ContainsAny(r.Name, " /\\:@*") || !strings.Contains(r.Name, ".") || len(r.Name) > 253 {
		return fmt.Errorf("certs: %q is not a domain name or an IP address", r.Name)
	}
	switch r.Challenge {
	case "":
		r.Challenge = HTTP
	case HTTP, TLS:
	case Webroot:
		if r.Webroot == "" {
			return errors.New("certs: webroot: the website's directory is missing")
		}
	default:
		return fmt.Errorf("certs: challenge: %q is not %s, %s or %s", r.Challenge, HTTP, Webroot, TLS)
	}
	if r.Challenge != Webroot {
		r.Webroot = ""
	}
	if r.HTTPAddr == "" {
		r.HTTPAddr = ":80"
	}
	if r.TLSAddr == "" {
		r.TLSAddr = ":443"
	}
	if r.CA == "" {
		r.CA = LetsEncrypt
	}
	if r.Profile == "" && isIP(r.Name) {
		r.Profile = ShortLived
	}
	if strings.ContainsAny(r.Email, " \r\n<>") {
		return errors.New("certs: the email is not an address")
	}
	return nil
}

// dirName is the directory of a name's certificate under dir.
func dirName(dir, name string) string {
	return filepath.Join(dir, strings.ReplaceAll(name, ":", "_"))
}

// Paths are where the certificate of name is kept under dir.
func Paths(dir, name string) (certFile, keyFile string) {
	d := dirName(dir, name)
	return filepath.Join(d, CertFile), filepath.Join(d, KeyFile)
}

// Obtain gets a certificate for r from the authority and keeps it under dir,
// in a directory of its name, with how it was got, to be renewed the same
// way. A key already there is used again, so that a pin of it stays true.
func Obtain(ctx context.Context, dir string, r Request, o Options) (Certificate, error) {
	if err := r.Check(); err != nil {
		return Certificate{}, err
	}
	if a, err := netip.ParseAddr(r.Name); err == nil && !o.LocalAddresses && (!a.IsGlobalUnicast() || a.IsPrivate()) {
		return Certificate{}, fmt.Errorf("certs: %s is not an address the authority can reach", r.Name)
	}
	d := dirName(dir, r.Name)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return Certificate{}, err
	}
	account, err := loadOrMakeKey(filepath.Join(dir, AccountFile))
	if err != nil {
		return Certificate{}, fmt.Errorf("certs: the account's key: %w", err)
	}
	key, err := loadOrMakeKey(filepath.Join(d, KeyFile))
	if err != nil {
		return Certificate{}, fmt.Errorf("certs: the certificate's key: %w", err)
	}
	client := &acme.Client{Key: account, DirectoryURL: r.CA, HTTPClient: o.HTTPClient, UserAgent: "novra"}
	var contact []string
	if r.Email != "" {
		contact = []string{"mailto:" + r.Email}
	}
	if _, err := client.Register(ctx, &acme.Account{Contact: contact}, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return Certificate{}, fmt.Errorf("certs: the account: %w", err)
	}

	ids := acme.DomainIDs(r.Name)
	if isIP(r.Name) {
		ids = acme.IPIDs(r.Name)
	}
	var opts []acme.OrderOption
	if r.Profile != "" {
		opts = append(opts, acme.WithOrderIssuanceProfile(acme.ProfileName(r.Profile)))
	}
	order, err := client.AuthorizeOrder(ctx, ids, opts...)
	if err != nil {
		return Certificate{}, fmt.Errorf("certs: the order: %w", err)
	}
	for _, url := range order.AuthzURLs {
		if err := prove(ctx, client, url, r); err != nil {
			return Certificate{}, err
		}
	}
	if order, err = client.WaitOrder(ctx, order.URI); err != nil {
		return Certificate{}, fmt.Errorf("certs: the order: %w", err)
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{}}
	if a, err := netip.ParseAddr(r.Name); err == nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, a.AsSlice())
	} else {
		tmpl.DNSNames = []string{r.Name}
		tmpl.Subject.CommonName = r.Name
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		return Certificate{}, err
	}
	der, _, err := client.CreateCertFromOrder(ctx, order, csr, true)
	if err != nil {
		return Certificate{}, fmt.Errorf("certs: the certificate: %w", err)
	}
	var chain []byte
	for _, b := range der {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b})...)
	}
	leaf, err := x509.ParseCertificate(der[0])
	if err != nil {
		return Certificate{}, err
	}
	if err := writeFile(filepath.Join(d, CertFile), chain, 0o644); err != nil {
		return Certificate{}, err
	}
	req, _ := json.MarshalIndent(r, "", "  ")
	if err := writeFile(filepath.Join(d, RequestFile), append(req, '\n'), 0o600); err != nil {
		return Certificate{}, err
	}
	return describe(r.Name, d, leaf), nil
}

// prove answers the authority's challenge of one authorization.
func prove(ctx context.Context, client *acme.Client, url string, r Request) error {
	z, err := client.GetAuthorization(ctx, url)
	if err != nil {
		return fmt.Errorf("certs: the authorization: %w", err)
	}
	if z.Status == acme.StatusValid {
		return nil
	}
	want := "http-01"
	if r.Challenge == TLS {
		want = "tls-alpn-01"
	}
	var chal *acme.Challenge
	for _, c := range z.Challenges {
		if c.Type == want {
			chal = c
		}
	}
	if chal == nil {
		return fmt.Errorf("certs: the authority does not offer %s for %s", want, r.Name)
	}
	stop, err := answer(client, chal, r)
	if err != nil {
		return fmt.Errorf("certs: %s: %w", want, err)
	}
	defer stop()
	if _, err := client.Accept(ctx, chal); err != nil {
		return fmt.Errorf("certs: %s: %w", want, err)
	}
	if _, err := client.WaitAuthorization(ctx, z.URI); err != nil {
		return fmt.Errorf("certs: %s for %s was not accepted: %w", want, r.Name, err)
	}
	return nil
}

// describe is a certificate in its files: due to be renewed when a third of
// its life is left.
func describe(name, dir string, leaf *x509.Certificate) Certificate {
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return Certificate{
		Name: name, Dir: dir,
		CertFile: filepath.Join(dir, CertFile), KeyFile: filepath.Join(dir, KeyFile),
		NotAfter: leaf.NotAfter, Renew: leaf.NotAfter.Add(-life / 3),
	}
}

// List returns the certificates kept under dir.
func List(dir string) ([]Certificate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Certificate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		d := filepath.Join(dir, e.Name())
		r, err := readRequest(d)
		if err != nil {
			continue
		}
		leaf, err := readLeaf(filepath.Join(d, CertFile))
		if err != nil {
			out = append(out, Certificate{Name: r.Name, Dir: d, CertFile: filepath.Join(d, CertFile), KeyFile: filepath.Join(d, KeyFile)})
			continue
		}
		out = append(out, describe(r.Name, d, leaf))
	}
	return out, nil
}

func readRequest(d string) (Request, error) {
	b, err := os.ReadFile(filepath.Join(d, RequestFile))
	if err != nil {
		return Request{}, err
	}
	var r Request
	if err := json.Unmarshal(b, &r); err != nil {
		return Request{}, err
	}
	return r, r.Check()
}

func readLeaf(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s holds no certificate", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

// Forget removes the certificate of name kept under dir.
func Forget(dir, name string) error {
	r := Request{Name: name}
	r.Check()
	return os.RemoveAll(dirName(dir, r.Name))
}

// RenewDue renews the certificates under dir that are due, each the way it
// was got, and returns those it renewed; it goes on past one that fails,
// and returns the failures together.
func RenewDue(ctx context.Context, dir string, o Options) ([]Certificate, error) {
	list, err := List(dir)
	if err != nil {
		return nil, err
	}
	var renewed []Certificate
	var errs []error
	for _, c := range list {
		if !c.Renew.IsZero() && o.now().Before(c.Renew) {
			continue
		}
		r, err := readRequest(c.Dir)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		nc, err := Obtain(ctx, dir, r, o)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		renewed = append(renewed, nc)
	}
	return renewed, errors.Join(errs...)
}

// Logger is what Keep says what it does with.
type Logger interface {
	Info(msg string, args ...any)
	Warn(msg string, args ...any)
}

// Keep renews the certificates under dir as they fall due, until ctx ends:
// it looks every hour, and again after an hour when a renewal fails.
func Keep(ctx context.Context, dir string, o Options, log Logger) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		renewed, err := RenewDue(ctx, dir, o)
		for _, c := range renewed {
			log.Info("certificate renewed", "name", c.Name, "until", c.NotAfter.Format(time.RFC3339))
		}
		if err != nil && ctx.Err() == nil {
			log.Warn("a certificate could not be renewed; trying again in an hour", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// loadOrMakeKey reads an ECDSA key from path, or makes one and keeps it
// there.
func loadOrMakeKey(path string) (crypto.Signer, error) {
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("%s holds no key", path)
		}
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			if ek, err2 := x509.ParseECPrivateKey(block.Bytes); err2 == nil {
				return ek, nil
			}
			return nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("%s holds a key that cannot sign", path)
		}
		return s, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := writeFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// writeFile writes b to path whole, or not at all.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
