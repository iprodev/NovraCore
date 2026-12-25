// SPDX-License-Identifier: AGPL-3.0-or-later

package server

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
	"encoding/hex"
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

	"github.com/iprodev/novracore/certs"
	"github.com/iprodev/novracore/internal/config"
)

// anAuthority makes an authority and a certificate it signed for names
// and ips, in PEM, with its key; the authority is what the test trusts as
// the system's.
func anAuthority(t *testing.T, names []string, ips []net.IP, notAfter time.Time) (ca *x509.Certificate, certPEM, keyPEM string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ = x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: names, IPAddresses: ips,
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	return ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

func trusting(t *testing.T, ca *x509.Certificate) {
	old := systemRoots
	systemRoots = func() (*x509.CertPool, error) {
		p := x509.NewCertPool()
		p.AddCert(ca)
		return p, nil
	}
	t.Cleanup(func() { systemRoots = old })
}

// served is the certificate a TLS way answers a handshake with no name.
func served(t *testing.T, addr string) *x509.Certificate {
	t.Helper()
	c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0]
}

func tlsChains(t *testing.T, ts *testServer) map[string]map[string]any {
	t.Helper()
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	out := map[string]map[string]any{}
	for _, c := range p.Chains {
		if strings.HasPrefix(c.Stages(), "relay > tls") {
			var o map[string]any
			json.Unmarshal(c.Session.Options, &o)
			out[c.Stages()] = o
		}
	}
	return out
}

// A way's certificate set from the API: the owner's own, for the address
// the way is reached at (so no name is sent, and none cut around), checked
// and kept beside the configuration; signed by an authority, it is not
// pinned in the links; bad ones are refused; and back to the server's own.
func TestWayCertificates(t *testing.T) {
	port := freePort(t, false)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ts := startServer(t, func(f *File) {
		f.Inbounds[0].Name, f.Inbounds[0].Listen, f.Inbounds[0].Address = "", addr, addr
	})
	chains := tlsChains(t, ts)
	for _, form := range []string{"whole", "split", "records", "pieces"} {
		if _, ok := chains["relay > tls:"+form+" > direct"]; !ok || len(chains) != 4 {
			t.Errorf("a way with no name to send has the forms %v, %s wanted", chains, form)
		}
	}
	for name, o := range chains {
		if o["pins"] == nil || o["name"] != nil {
			t.Errorf("%s, the server's own certificate: %v", name, o)
		}
	}
	if v := ts.Ways()[0].Cert; v == nil || v.Source != CertSelf || v.Trusted || v.For != "127.0.0.1" {
		t.Errorf("the server's own: %+v", v)
	}

	ca, certPEM, keyPEM := anAuthority(t, []string{"own.novra.test"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(20*time.Hour))
	trusting(t, ca)
	put := func(req CertRequest) (*http.Response, []WayView) {
		b, _ := json.Marshal(req)
		r, _ := http.NewRequest(http.MethodPut, ts.api+"/api/inbounds/1/certificate", bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer "+ts.token)
		resp, err := ts.client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var v []WayView
		json.NewDecoder(resp.Body).Decode(&v)
		return resp, v
	}
	resp, views := put(CertRequest{Use: UseFiles, Certificate: certPEM, Key: keyPEM})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("own certificate: %s", resp.Status)
	}
	v := views[0].Cert
	block, _ := pem.Decode([]byte(certPEM))
	sum := sha256.Sum256(block.Bytes)
	if v == nil || v.Source != "file" || !v.Fits || !v.Trusted || v.Issuer != "Test Authority" || !strings.Contains(strings.Join(v.Names, " "), "127.0.0.1") || v.Fingerprint != hex.EncodeToString(sum[:]) {
		t.Errorf("the owner's certificate: %+v", v)
	}
	f := ts.File()
	if !strings.HasPrefix(f.Inbounds[0].Certificate, filepath.Join(filepath.Dir(ts.path), OwnCertsDir)) {
		t.Errorf("kept at %s", f.Inbounds[0].Certificate)
	}
	if fi, err := os.Stat(f.Inbounds[0].CertificateKey); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the key's file: %v %v", fi, err)
	}
	time.Sleep(300 * time.Millisecond)
	if got := served(t, addr); got.Issuer.CommonName != "Test Authority" {
		t.Errorf("served with no name: %v", got.Subject)
	}
	for name, o := range tlsChains(t, ts) {
		if o["pins"] != nil || o["name"] != nil {
			t.Errorf("%s, a certificate an authority signed: %v", name, o)
		}
	}

	// Refused: a key of another, an ended certificate, a way of no
	// certificate, a use there is not.
	_, _, otherKey := anAuthority(t, []string{"x.test"}, nil, time.Now().Add(time.Hour))
	_, ended, endedKey := anAuthority(t, []string{"x.test"}, nil, time.Now().Add(-time.Hour))
	for name, req := range map[string]CertRequest{
		"another's key": {Use: UseFiles, Certificate: certPEM, Key: otherKey},
		"ended":         {Use: UseFiles, Certificate: ended, Key: endedKey},
		"no use":        {Use: "borrowed"},
	} {
		if resp, _ := put(req); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %s", name, resp.Status)
		}
	}
	r, _ := http.NewRequest(http.MethodPut, ts.api+"/api/inbounds/2/certificate", strings.NewReader(`{"use":"self"}`))
	r.Header.Set("Authorization", "Bearer "+ts.token)
	if resp, err := ts.client.Do(r); err != nil || resp.StatusCode != http.StatusBadRequest {
		t.Errorf("a DNS way's certificate: %v %v", resp, err)
	}

	// Back to the server's own.
	if resp, views := put(CertRequest{Use: UseSelf}); resp.StatusCode != http.StatusOK || views[0].Cert.Source != CertSelf {
		t.Errorf("back to its own: %s %+v", resp.Status, views)
	}
	for name, o := range tlsChains(t, ts) {
		if o["pins"] == nil {
			t.Errorf("%s, its own again, is not pinned", name)
		}
	}
}

// Let's Encrypt (Pebble here) asked for a way's certificate for the
// address it is reached at, its challenge answered by the server's own
// plain HTTP way on the port the authority looks at.
func TestWayCertificateFromLetsEncrypt(t *testing.T) {
	httpPort, tlsPort := freePort(t, false), freePort(t, false)
	directory, client := pebbleFor(t, httpPort, tlsPort)
	port := freePort(t, false)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ts := startServer(t, func(f *File) {
		f.Inbounds[0].Name, f.Inbounds[0].Listen, f.Inbounds[0].Address = "", addr, addr
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", httpPort), Address: "127.0.0.1", Path: "/plain-secret", Plain: true})
	})
	ts.acmeCA, ts.acmePorts = directory, []int{httpPort, tlsPort}
	ts.acmeOptions = certs.Options{HTTPClient: client, LocalAddresses: true}
	time.Sleep(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	views, err := ts.SetWayCertificate(ctx, 1, CertRequest{Use: UseLetsEncrypt})
	if err != nil {
		t.Fatal(err)
	}
	v := views[0].Cert
	if v == nil || v.Source != UseLetsEncrypt || !v.Fits || len(v.Names) != 1 || v.Names[0] != "127.0.0.1" {
		t.Errorf("from Let's Encrypt: %+v", v)
	}
	if life := v.NotAfter.Sub(time.Now()); life > 7*24*time.Hour {
		t.Errorf("an address's certificate for %v", life)
	}
	time.Sleep(300 * time.Millisecond)
	if got := served(t, addr); len(got.IPAddresses) != 1 || !got.IPAddresses[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Errorf("served: %v %v", got.Subject, got.IPAddresses)
	}
	// The plain way still carries sessions.
	if resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", httpPort)); err != nil || resp.StatusCode != http.StatusOK {
		t.Errorf("the plain way after: %v %v", resp, err)
	}
}

// pebbleFor starts Pebble, Let's Encrypt's test authority, if it is
// installed (on PATH, or at $PEBBLE).
func pebbleFor(t *testing.T, httpPort, tlsPort int) (directory string, client *http.Client) {
	t.Helper()
	bin := os.Getenv("PEBBLE")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("pebble"); err != nil {
			t.Skip("pebble is not installed (go install github.com/letsencrypt/pebble/v2/cmd/pebble@latest)")
		}
	}
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pebble"}, DNSNames: []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600)
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	port, mgmt := freePort(t, false), freePort(t, false)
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

// A way reached through a CDN: none (plain HTTP from the CDN), the
// server's own (kept as its own, not taken for none), and none again; a
// way not reached through a CDN cannot have none.
func TestCertificatesOfCDNWays(t *testing.T) {
	port := freePort(t, false)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundXHTTP, Listen: addr, Host: "h2.novra.test", Path: "/way"})
	})
	ctx := context.Background()
	plainAnswers := func() bool {
		resp, err := http.Get("http://" + addr + "/")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return true
	}
	tlsAnswers := func() bool {
		c, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "h2.novra.test"})
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	if ts.Ways()[2].Cert != nil || !plainAnswers() {
		t.Fatalf("none at first: %+v", ts.Ways()[2].Cert)
	}
	views, err := ts.SetWayCertificate(ctx, 3, CertRequest{Use: UseSelf})
	if err != nil {
		t.Fatal(err)
	}
	if c := views[2].Cert; c == nil || c.Source != CertSelf || ts.File().Inbounds[2].Certificate != CertSelf {
		t.Fatalf("the server's own: %+v, kept as %q", c, ts.File().Inbounds[2].Certificate)
	}
	if !tlsAnswers() {
		t.Error("with its own certificate it does not answer TLS")
	}
	views, err = ts.SetWayCertificate(ctx, 3, CertRequest{Use: UseNone})
	if err != nil {
		t.Fatal(err)
	}
	if views[2].Cert != nil || ts.File().Inbounds[2].Certificate != "" || !plainAnswers() {
		t.Errorf("none again: %+v", views[2].Cert)
	}
	if _, err := ts.SetWayCertificate(ctx, 1, CertRequest{Use: UseNone}); err == nil || !strings.Contains(err.Error(), "CDN") {
		t.Errorf("none for a TLS way: %v", err)
	}
}

// A certificate from its files on the server: read where they are, said
// so, and checked first.
func TestCertificateFromPaths(t *testing.T) {
	port := freePort(t, false)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ts := startServer(t, func(f *File) {
		f.Inbounds[0].Name, f.Inbounds[0].Listen, f.Inbounds[0].Address = "", addr, addr
	})
	ctx := context.Background()
	ca, certPEM, keyPEM := anAuthority(t, nil, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(20*time.Hour))
	trusting(t, ca)
	_, otherCert, _ := anAuthority(t, nil, []net.IP{net.ParseIP("127.0.0.1")}, time.Now().Add(20*time.Hour))
	dir := filepath.Join(t.TempDir(), "live", "novra.test")
	os.MkdirAll(dir, 0o755)
	certPath, keyPath, otherPath := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), filepath.Join(dir, "other.pem")
	os.WriteFile(certPath, []byte(certPEM), 0o644)
	os.WriteFile(keyPath, []byte(keyPEM), 0o600)
	os.WriteFile(otherPath, []byte(otherCert), 0o644)

	for _, c := range []struct {
		why        string
		cert, key  string
		wantInText string
	}{
		{"one path", certPath, "", "both"},
		{"a relative path", "live/fullchain.pem", keyPath, "from the root"},
		{"no such file", filepath.Join(dir, "nothing.pem"), keyPath, "no file"},
		{"a home directory", "/home/someone/fullchain.pem", keyPath, "cannot see"},
		{"a key of another certificate", otherPath, keyPath, "go together"},
	} {
		_, err := ts.SetWayCertificate(ctx, 1, CertRequest{Use: UsePaths, CertificatePath: c.cert, KeyPath: c.key})
		if err == nil || !strings.Contains(err.Error(), c.wantInText) {
			t.Errorf("%s: %v", c.why, err)
		}
	}
	if os.Geteuid() != 0 {
		os.Chmod(keyPath, 0)
		_, err := ts.SetWayCertificate(ctx, 1, CertRequest{Use: UsePaths, CertificatePath: certPath, KeyPath: keyPath})
		if err == nil || !strings.Contains(err.Error(), "setfacl") {
			t.Errorf("a key the server cannot read: %v", err)
		}
		os.Chmod(keyPath, 0o600)
	}

	views, err := ts.SetWayCertificate(ctx, 1, CertRequest{Use: UsePaths, CertificatePath: certPath, KeyPath: keyPath})
	if err != nil {
		t.Fatal(err)
	}
	v := views[0].Cert
	if v == nil || v.Source != "file" || v.Path != certPath || !v.Trusted || !v.Fits {
		t.Errorf("the certificate from its paths: %+v", v)
	}
	if f := ts.File(); f.Inbounds[0].Certificate != certPath || f.Inbounds[0].CertificateKey != keyPath {
		t.Errorf("kept as %s and %s", f.Inbounds[0].Certificate, f.Inbounds[0].CertificateKey)
	}
	if got := served(t, addr); !strings.Contains(certPEM, base64Lines(got.Raw)) {
		t.Error("the way does not answer with the certificate at the path")
	}
	// The server's own again is named, and has no path.
	views, _ = ts.SetWayCertificate(ctx, 1, CertRequest{Use: UseSelf})
	if v := views[0].Cert; v == nil || v.Source != CertSelf || v.Path != "" {
		t.Errorf("the server's own again: %+v", v)
	}
}

// base64Lines is a certificate's DER as its PEM has it, the first line.
func base64Lines(der []byte) string {
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	lines := strings.Split(string(b), "\n")
	return lines[1]
}
