// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/noise"
)

func TestCDNCandidates(t *testing.T) {
	var prefixes []netip.Prefix
	for _, r := range CloudflareRanges {
		prefixes = append(prefixes, netip.MustParsePrefix(r))
	}
	got, err := cdnCandidates(CloudflareRanges, 400)
	if err != nil || len(got) != 400 {
		t.Fatalf("%d candidates, %v", len(got), err)
	}
	blocks := map[netip.Prefix]bool{}
	for _, a := range got {
		in := false
		for _, p := range prefixes {
			in = in || p.Contains(a)
		}
		if !in || !a.Is4() {
			t.Fatalf("%s is in no range", a)
		}
		if b := a.As4(); b[3] == 0 || b[3] == 255 {
			t.Fatalf("%s ends in 0 or 255", a)
		}
		block := netip.PrefixFrom(a, 24).Masked()
		if blocks[block] {
			t.Fatalf("two in %s", block)
		}
		blocks[block] = true
	}

	// Fewer blocks than asked for: each once.
	got, err = cdnCandidates([]string{"10.0.0.0/23", "10.9.9.9/32"}, 50)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	seen := map[string]bool{}
	for _, a := range got {
		seen[netip.PrefixFrom(a, 24).Masked().String()] = true
	}
	if !seen["10.0.0.0/24"] || !seen["10.0.1.0/24"] || !seen["10.9.9.0/24"] {
		t.Fatalf("blocks %v", seen)
	}
	if got, _ := cdnCandidates([]string{"2606:4700::/32"}, 3); len(got) != 3 || !got[0].Is6() {
		t.Fatalf("IPv6: %v", got)
	}
	if _, err := cdnCandidates([]string{"104.16.0.0"}, 3); err == nil {
		t.Fatal("an address taken for a range")
	}
}

// cdnTestServer listens on ip with TLS for name, its certificate from a CA
// of its own (returned as PEM), and closes each connection after its
// handshake: a CDN that answers for the name, and carries nothing.
func cdnTestServer(t *testing.T, ip, name string) (int, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(ip, "0"), &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Skipf("no listening on %s: %v", ip, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func TestScanCDN(t *testing.T) {
	const host = "scan.test"
	port, ca := cdnTestServer(t, "127.0.0.2", host)
	_, pub, _ := noise.GenerateKey()
	user, _, _ := noise.GenerateKey()
	cdn := steadyChain(t, "cdn", "127.0.0.1:"+strconv.Itoa(port), map[string]any{
		"host": host, "path": "/ws", "ca": ca, "fragment": false,
		"server_key": noise.FormatKey(pub), "user_key": noise.FormatKey(user)})
	other := steadyChain(t, "tls", "127.0.0.1:1", map[string]any{"server_key": noise.FormatKey(pub), "user_key": noise.FormatKey(user)})
	p := config.Profile{ID: "p", Name: "p", Chains: []config.Chain{other, cdn}}

	e := New(Config{Registry: builtin.Registry()})
	if err := e.ScanCDN(config.Profile{ID: "q", Chains: []config.Chain{other}}, CDNScanOptions{Chain: -1}); err != ErrNoCDN {
		t.Fatalf("a profile with no way through a CDN: %v", err)
	}
	if err := e.ScanCDN(p, CDNScanOptions{Chain: 0}); err != ErrNoCDN {
		t.Fatalf("a chain not through a CDN: %v", err)
	}

	sub := e.Subscribe()
	defer sub.Cancel()
	var kept []string
	err := e.ScanCDN(p, CDNScanOptions{Chain: -1, Ranges: []string{"127.0.0.2/32", "127.0.0.3/32", "127.0.0.1/32"},
		Done: func(_ int, found []string) { kept = found }})
	if err != nil {
		t.Fatal(err)
	}
	var states []string
	var checking *CDNScanUpdate
	timeout := time.After(30 * time.Second)
	for {
		var u Update
		select {
		case u = <-sub.C:
		case <-timeout:
			t.Fatalf("the search did not end: %v", states)
		}
		if u.CDNScan == nil {
			continue
		}
		c := *u.CDNScan
		if c.Profile != "p" || c.Chain != 1 {
			t.Fatalf("update for %s/%d", c.Profile, c.Chain)
		}
		if len(states) == 0 || states[len(states)-1] != c.State {
			states = append(states, c.State)
		}
		if c.State == "checking" {
			checking = &c
		}
		if c.State != "searching" && c.State != "checking" {
			// The CDN answers at 127.0.0.2 alone, and carries nothing.
			if c.State != "failed" || len(c.Found) != 0 || c.Error == "" {
				t.Fatalf("end %+v", c)
			}
			break
		}
	}
	if checking == nil || len(checking.Found) != 1 || checking.Found[0].Address != "127.0.0.2" || checking.Found[0].RTTMS <= 0 {
		t.Fatalf("what was checked: %+v (states %v)", checking, states)
	}
	if kept != nil {
		t.Fatalf("kept %v, of which none carried the way", kept)
	}
	if states[0] != "searching" {
		t.Fatalf("states %v", states)
	}
	if e.CancelCDNScan() {
		t.Fatal("a search was cancelled after it ended")
	}
}

func TestOnlyAt(t *testing.T) {
	c := steadyChain(t, "cdn", "cdn.example.org:8443", map[string]any{"host": "cdn.example.org", "servers": []string{"1.2.3.4"}})
	one, err := onlyAt(c, "104.16.1.2")
	if err != nil {
		t.Fatal(err)
	}
	var o map[string]any
	json.Unmarshal(one.Session.Options, &o)
	if o["server"] != "104.16.1.2:8443" || o["only"] != true || o["servers"] != nil || o["host"] != "cdn.example.org" {
		t.Fatalf("options %v", o)
	}
	var before map[string]any
	json.Unmarshal(c.Session.Options, &before)
	if before["server"] != "cdn.example.org:8443" {
		t.Fatal("the way itself was changed")
	}
}
