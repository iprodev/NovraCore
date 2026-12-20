// SPDX-License-Identifier: AGPL-3.0-or-later

package certs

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
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRequestsAreChecked(t *testing.T) {
	for _, tc := range []struct {
		r   Request
		bad string
	}{
		{Request{Name: "Example.COM."}, ""},
		{Request{Name: "203.0.113.5", Challenge: TLS}, ""},
		{Request{Name: "::ffff:203.0.113.5"}, ""},
		{Request{Name: "example.com", Challenge: Webroot, Webroot: "/var/www/html"}, ""},
		{Request{}, "missing"},
		{Request{Name: "localhost"}, "not a domain"},
		{Request{Name: "a b.com"}, "not a domain"},
		{Request{Name: "example.com", Challenge: "dns"}, "challenge"},
		{Request{Name: "example.com", Challenge: Webroot}, "webroot"},
		{Request{Name: "example.com", Email: "a b@c"}, "email"},
	} {
		r := tc.r
		err := r.Check()
		if (tc.bad == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.bad)) {
			t.Errorf("%+v: %v", tc.r, err)
		}
	}
	r := Request{Name: "::ffff:203.0.113.5"}
	r.Check()
	if r.Name != "203.0.113.5" || r.Profile != ShortLived || r.Challenge != HTTP || r.HTTPAddr != ":80" || r.CA != LetsEncrypt {
		t.Errorf("the defaults of an IP address: %+v", r)
	}
	r = Request{Name: "Example.COM."}
	r.Check()
	if r.Name != "example.com" || r.Profile != "" {
		t.Errorf("the defaults of a name: %+v", r)
	}
	if _, err := Obtain(context.Background(), t.TempDir(), Request{Name: "10.0.0.1"}, Options{}); err == nil || !strings.Contains(err.Error(), "reach") {
		t.Errorf("a private address: %v", err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// selfCert makes a certificate for localhost and 127.0.0.1, for Pebble's
// own HTTPS.
func selfCert(t *testing.T, dir string) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "pebble.crt"), filepath.Join(dir, "pebble.key")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
	pool = x509.NewCertPool()
	c, _ := x509.ParseCertificate(der)
	pool.AddCert(c)
	return certFile, keyFile, pool
}

// pebble starts Pebble, Let's Encrypt's test authority, if it is installed
// (on PATH, or at $PEBBLE): it proves names on the ports it is given.
func pebble(t *testing.T, httpPort, tlsPort int, alwaysValid bool) (directory string, client *http.Client) {
	t.Helper()
	bin := os.Getenv("PEBBLE")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("pebble"); err != nil {
			t.Skip("pebble is not installed (go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest)")
		}
	}
	dir := t.TempDir()
	certFile, keyFile, pool := selfCert(t, dir)
	port, mgmt := freePort(t), freePort(t)
	conf := map[string]any{"pebble": map[string]any{
		"listenAddress": fmt.Sprintf("127.0.0.1:%d", port), "managementListenAddress": fmt.Sprintf("127.0.0.1:%d", mgmt),
		"certificate": certFile, "privateKey": keyFile, "httpPort": httpPort, "tlsPort": tlsPort,
		"retryAfter": map[string]int{"authz": 1, "order": 1}, "keyAlgorithm": "ecdsa",
		"profiles": map[string]any{
			"default":    map[string]any{"description": "the usual", "validityPeriod": 7776000},
			"shortlived": map[string]any{"description": "six days", "validityPeriod": 518400},
		},
	}}
	b, _ := json.Marshal(conf)
	path := filepath.Join(dir, "pebble.json")
	os.WriteFile(path, b, 0o600)
	cmd := exec.Command(bin, "-config", path, "-dnsserver", "127.0.0.1:1")
	cmd.Env = append(os.Environ(), "PEBBLE_VA_NOSLEEP=1", "PEBBLE_WFE_NONCEREJECT=0", "PEBBLE_AUTHZREUSE=0")
	if alwaysValid {
		cmd.Env = append(cmd.Env, "PEBBLE_VA_ALWAYS_VALID=1")
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("pebble:\n%s", out.String())
		}
	})
	client = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	directory = fmt.Sprintf("https://127.0.0.1:%d/dir", port)
	for range 100 {
		if resp, err := client.Get(directory); err == nil {
			resp.Body.Close()
			return directory, client
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("pebble did not start:\n%s", out.String())
	return "", nil
}

func pinOf(t *testing.T, certFile string) []byte {
	t.Helper()
	leaf, err := readLeaf(certFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	return sum[:]
}

// Certificates for an IP address, by each way of proving it: the short-lived
// profile, the key kept across renewals, renewal when due, the reloader
// taking the new one.
func TestObtainWithPebble(t *testing.T) {
	httpPort, tlsPort := freePort(t), freePort(t)
	directory, client := pebble(t, httpPort, tlsPort, false)
	o := Options{HTTPClient: client, LocalAddresses: true}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()

	r := Request{Name: "127.0.0.1", CA: directory, HTTPAddr: fmt.Sprintf("127.0.0.1:%d", httpPort), TLSAddr: fmt.Sprintf("127.0.0.1:%d", tlsPort)}
	c, err := Obtain(ctx, dir, r, o)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := readLeaf(c.CertFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.IPAddresses) != 1 || !leaf.IPAddresses[0].Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("the certificate's addresses: %v", leaf.IPAddresses)
	}
	if life := leaf.NotAfter.Sub(leaf.NotBefore); life > 7*24*time.Hour {
		t.Errorf("not short-lived: %v", life)
	}
	if fi, _ := os.Stat(c.KeyFile); fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's mode: %v", fi.Mode())
	}
	pin := pinOf(t, c.CertFile)
	reloader, err := NewReloader(c.CertFile, c.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	first := reloader.Certificate().Leaf.SerialNumber

	// By TLS, and by a website's files: renewed with the same key.
	r.Challenge = TLS
	if _, err := Obtain(ctx, dir, r, o); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	site := &http.Server{Addr: r.HTTPAddr, Handler: http.FileServer(http.Dir(root))}
	go site.ListenAndServe()
	defer site.Close()
	time.Sleep(100 * time.Millisecond)
	r.Challenge, r.Webroot = Webroot, root
	if _, err := Obtain(ctx, dir, r, o); err != nil {
		t.Fatal(err)
	}
	site.Close()
	if left, _ := os.ReadDir(filepath.Join(root, ".well-known", "acme-challenge")); len(left) != 0 {
		t.Errorf("answers left in the website: %v", left)
	}
	if !bytes.Equal(pinOf(t, c.CertFile), pin) {
		t.Errorf("the key changed")
	}

	// Not due: nothing renewed. Due: renewed the way it was last got.
	list, _ := List(dir)
	if len(list) != 1 || list[0].Name != "127.0.0.1" || list[0].Renew.IsZero() {
		t.Fatalf("the list: %+v", list)
	}
	if renewed, err := RenewDue(ctx, dir, o); err != nil || len(renewed) != 0 {
		t.Errorf("not due: %v, %v", renewed, err)
	}
	site = &http.Server{Addr: r.HTTPAddr, Handler: http.FileServer(http.Dir(root))}
	go site.ListenAndServe()
	defer site.Close()
	time.Sleep(100 * time.Millisecond)
	later := o
	later.Now = func() time.Time { return list[0].Renew.Add(time.Minute) }
	if renewed, err := RenewDue(ctx, dir, later); err != nil || len(renewed) != 1 {
		t.Errorf("due: %v, %v", renewed, err)
	}
	reloader.checked = time.Time{}
	if reloader.Certificate().Leaf.SerialNumber.Cmp(first) == 0 {
		t.Errorf("the reloader did not take the renewed certificate")
	}

	// A port that is taken is said plainly.
	site.Close()
	busy, err := net.Listen("tcp", r.HTTPAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	r.Challenge, r.Webroot = HTTP, ""
	// Pebble gives back a valid authorization 1 time in 100 even when told
	// not to (rand.Intn(100) > 0 in its order): a certificate got that way
	// needed no port, so it is asked again.
	for try := 1; ; try++ {
		_, err := Obtain(ctx, dir, r, o)
		if err != nil && strings.Contains(err.Error(), "taken") {
			break
		}
		if err != nil || try == 4 {
			t.Errorf("a taken port: %v", err)
			break
		}
	}
}

// A certificate for a name, with Pebble taking every answer as right (the
// answers themselves are those of an address, above).
func TestObtainANameWithPebble(t *testing.T) {
	directory, client := pebble(t, freePort(t), freePort(t), true)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	c, err := Obtain(ctx, dir, Request{Name: "novra.example", CA: directory, Email: "ops@novra.example", HTTPAddr: "127.0.0.1:0"}, Options{HTTPClient: client})
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := readLeaf(c.CertFile)
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "novra.example" {
		t.Errorf("the certificate: %v, %v", leaf.DNSNames, leaf.NotAfter.Sub(leaf.NotBefore))
	}
	if _, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile); err != nil {
		t.Error(err)
	}
	if err := Forget(dir, "novra.example"); err != nil {
		t.Fatal(err)
	}
	if list, _ := List(dir); len(list) != 0 {
		t.Errorf("forgotten, still listed: %+v", list)
	}
}
