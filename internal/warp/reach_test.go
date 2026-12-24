// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// censor stands in front of addr and stops the connections whose first
// bytes stop says, as a censor would: they get nothing back, ever.
func censor(t *testing.T, addr string, stop func(first []byte) bool) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	stopped := new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				first := make([]byte, 16384)
				n, err := c.Read(first)
				if err != nil {
					return
				}
				if stop(first[:n]) {
					stopped.Add(1)
					io.Copy(io.Discard, c)
					return
				}
				up, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(first[:n])
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String(), stopped
}

// localhostServer starts an HTTPS server with a certificate for localhost,
// and returns its port and the authority to trust.
func localhostServer(t *testing.T, h http.Handler) (string, *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return port, roots
}

// The API is reached in pieces first, which takes it past a censor that
// reads its name; where pieces are what is stopped, it is reached whole
// soon after.
func TestTheAPIIsReachedPastACensor(t *testing.T) {
	port, roots := localhostServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"config":{"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}]}}`)
	}))
	ask := func(censorPort string, within time.Duration) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), within)
		defer cancel()
		c := &Client{BaseURL: "https://localhost:" + censorPort, roots: roots}
		_, err := c.OnMASQUE(ctx, "d1", "t")
		return err
	}

	// A censor that reads the name.
	byName, stoppedByName := censor(t, "127.0.0.1:"+port, func(first []byte) bool { return bytes.Contains(first, []byte("localhost")) })
	_, p, _ := net.SplitHostPort(byName)
	began := time.Now()
	if err := ask(p, 6*time.Second); err != nil {
		t.Fatalf("past a censor of names: %v", err)
	}
	if n := stoppedByName.Load(); n != 0 || time.Since(began) > 2*time.Second {
		t.Errorf("the censor stopped %d connections; it took %v", n, time.Since(began))
	}

	// One that stops a ClientHello in pieces: a first record that does
	// not hold the whole of it.
	byPieces, stoppedByPieces := censor(t, "127.0.0.1:"+port, func(first []byte) bool {
		if len(first) < 9 || first[0] != 0x16 || first[5] != 1 {
			return false
		}
		record := int(binary.BigEndian.Uint16(first[3:5]))
		hello := int(first[6])<<16 | int(first[7])<<8 | int(first[8])
		return record < hello+4
	})
	_, p, _ = net.SplitHostPort(byPieces)
	began = time.Now()
	if err := ask(p, 4*time.Second); err != nil {
		t.Fatalf("past a censor of pieces: %v", err)
	}
	if n := stoppedByPieces.Load(); n != 1 {
		t.Errorf("the censor stopped %d connections", n)
	}
	if took := time.Since(began); took < apiAfter || took > apiAfter+time.Second {
		t.Errorf("the second way began after %v, not after %v", took, apiAfter)
	}
}

// The API is asked at each of its names and addresses until one answers: past one
// that leads nowhere, one that something else is at, and one whose connection is
// made and carries nothing after.
func TestTheAPIIsAskedElsewhere(t *testing.T) {
	const answer = `{"config":{"peers":[{"public_key":"bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="}]}}`
	var asked atomic.Int32
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"api.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	// One machine at several addresses, each with something else before it.
	silent := make(chan struct{})
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if host, _, _ := net.SplitHostPort(r.Context().Value(http.LocalAddrContextKey).(net.Addr).String()); host == "127.0.0.3" {
			<-silent
			return
		}
		if r.Host != "api.example.test" {
			t.Errorf("asked for %s", r.Host)
		}
		io.WriteString(w, answer)
	}))
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	s.Listener.Close()
	s.Listener = ln
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.StartTLS()
	defer s.Close()
	defer close(silent) // ends what does not answer, which Close waits for
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	defer func(d time.Duration) { apiAnswers = d }(apiAnswers)
	apiAnswers = 500 * time.Millisecond
	ask := func(routes ...string) (time.Duration, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		began := time.Now()
		onMASQUE, err := (&Client{Routes: routes, roots: roots, port: port}).OnMASQUE(ctx, "d1", "t")
		if err == nil && onMASQUE {
			t.Error("on MASQUE")
		}
		return time.Since(began), err
	}
	// A name with no address, then one the certificate is not for, then the
	// right one.
	if took, err := ask("nowhere.example.invalid", "other.example.test@127.0.0.1", "api.example.test@127.0.0.1"); err != nil || took > 2*time.Second {
		t.Errorf("past two that fail: %v after %v", err, took)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("asked %d times", n)
	}
	// One whose connection is made and carries no answer.
	if took, err := ask("api.example.test@127.0.0.3", "api.example.test@127.0.0.1"); err != nil || took < apiAnswers || took > 2*time.Second {
		t.Errorf("past one that does not answer: %v after %v", err, took)
	}
	if _, err := ask("nowhere.example.invalid"); err == nil {
		t.Error("asked nowhere, and answered")
	}
}
