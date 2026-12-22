// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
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
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// fakeCDN listens on ip with TLS for name, its certificate from a CA of
// its own (returned as PEM), and finishes handshakes alone.
func fakeCDN(t *testing.T, ip, name string) (port int, caPEM string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", net.JoinHostPort(ip, "0"), &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"http/1.1"},
	})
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
				defer c.Close()
				c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				c.Read(buf)
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

// closedPort is a port nothing listens on, on 127.0.0.1.
func closedPort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func cdnOpts(t *testing.T, o map[string]any) json.RawMessage {
	t.Helper()
	_, pub, _ := noise.GenerateKey()
	o["server_key"] = noise.FormatKey(pub)
	if o["path"] == nil {
		o["path"] = "/ws"
	}
	raw, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCDNTriesItsCleanAddresses(t *testing.T) {
	const host = "cdn.test"
	cdnGood.Delete(host)
	t.Cleanup(func() { cdnGood.Delete(host) })
	port, ca := fakeCDN(t, "127.0.0.2", host)
	dead := closedPort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The server's own address answers nothing; the link's other one
	// does.
	raw := cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false,
		"server": "127.0.0.1:" + strconv.Itoa(dead), "servers": []string{"127.0.0.2:" + strconv.Itoa(port)}})
	st, err := newCDN(ctx, transport.Env{}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	s := st.(*CDN)
	defer s.Close()
	conn, err := s.reach(ctx)
	if err != nil {
		t.Fatalf("the CDN was not reached at its clean address: %v", err)
	}
	conn.Close()
	if v, ok := cdnGood.Load(host); !ok || v.(transport.Address).String() != "127.0.0.2:"+strconv.Itoa(port) {
		t.Fatalf("the address that answered is not remembered: %v", v)
	}
	if list := s.places.addresses(); list[0].String() != "127.0.0.2:"+strconv.Itoa(port) {
		t.Fatalf("the address that answered last is not tried first: %v", list)
	}

	// The user's own come before the link's: an address alone takes the
	// server's port.
	cdnGood.Delete(host)
	raw = cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false,
		"server": "127.0.0.1:" + strconv.Itoa(port), "servers": []string{"127.0.0.3"}})
	st, err = newCDN(ctx, transport.Env{CDN: func() []string { return []string{"127.0.0.2", "bad"} }}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	s = st.(*CDN)
	defer s.Close()
	want := []string{"127.0.0.2:" + strconv.Itoa(port), "127.0.0.3:" + strconv.Itoa(port), "127.0.0.1:" + strconv.Itoa(port)}
	list := s.places.addresses()
	if len(list) != len(want) {
		t.Fatalf("addresses %v, want %v", list, want)
	}
	for i := range want {
		if list[i].String() != want[i] {
			t.Fatalf("addresses %v, want %v", list, want)
		}
	}

	// Only, the server's own alone, which answers nothing here.
	cdnGood.Store(host, mustAddr(t, "127.0.0.2:"+strconv.Itoa(port)))
	raw = cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false, "only": true,
		"server": "127.0.0.1:" + strconv.Itoa(dead), "servers": []string{"127.0.0.2:" + strconv.Itoa(port)}})
	st, err = newCDN(ctx, transport.Env{}, carrier.Direct{}, raw)
	if err != nil {
		t.Fatal(err)
	}
	s = st.(*CDN)
	defer s.Close()
	if _, err := s.reach(ctx); err == nil {
		t.Fatal("only: another address than the server's was tried")
	}

	// A bad address in the link is refused.
	if _, err := newCDN(ctx, transport.Env{}, carrier.Direct{}, cdnOpts(t, map[string]any{"host": host, "servers": []string{"cdn.example.org"}})); err == nil {
		t.Fatal("a name among the servers")
	}
}

func TestCDNProbe(t *testing.T) {
	const host = "probe.test"
	port, ca := fakeCDN(t, "127.0.0.2", host)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw := cdnOpts(t, map[string]any{"host": host, "ca": ca, "fragment": false})
	took, err := CDNProbe(ctx, carrier.Direct{}, raw, mustAddr(t, "127.0.0.2:"+strconv.Itoa(port)))
	if err != nil || took <= 0 {
		t.Fatalf("probe: %v %v", took, err)
	}
	// Another name than the certificate's: no.
	raw = cdnOpts(t, map[string]any{"host": "other.test", "ca": ca, "fragment": false})
	if _, err := CDNProbe(ctx, carrier.Direct{}, raw, mustAddr(t, "127.0.0.2:"+strconv.Itoa(port))); err == nil {
		t.Fatal("the CDN answered for a name it does not serve")
	}
	if _, err := CDNProbe(ctx, carrier.Direct{}, raw, mustAddr(t, "127.0.0.1:"+strconv.Itoa(closedPort(t)))); err == nil {
		t.Fatal("an address where nothing listens")
	}
}

func mustAddr(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
