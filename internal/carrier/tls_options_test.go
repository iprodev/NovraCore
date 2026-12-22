// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/tlsfrag"
)

// nameCensor stands before addr and stops, for good, a connection whose
// first bytes hold name: what a censor that filters TLS by the name in
// the ClientHello does.
func nameCensor(t *testing.T, addr, name string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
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
				first := make([]byte, 16384)
				n, err := c.Read(first)
				if err != nil {
					return
				}
				if bytes.Contains(first[:n], []byte(name)) {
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
	return ln.Addr().String()
}

// ask sends one query to a resolver and reports how it went.
func ask(e Endpoint, o Options) error {
	c := NewClient(e, o)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, err := c.Exchange(ctx, namedQuery("q.t.example.com.", 7))
	return err
}

// Resolvers over TLS of one's own, with a certificate of their own
// making: passed by a pinned key or a given authority, refused without.
func TestPinsAndAnAuthorityOfOnesOwn(t *testing.T) {
	cert, _ := testCertificate(t)
	r := newStreamResolver(t, &cert, 0)
	e := r.endpoint(SchemeTLS, "dns.example")
	if err := ask(e, Options{}); err == nil {
		t.Fatal("a certificate of its own was taken without a pin")
	}
	pin := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	if err := ask(e, Options{Pins: [][32]byte{pin}}); err != nil {
		t.Errorf("with its key pinned: %v", err)
	}
	if err := ask(e, Options{Pins: [][32]byte{{1, 2, 3}}}); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Errorf("with another key pinned: %v", err)
	}
	// The same through a carrier's options, and an authority in PEM.
	o, err := TLSOptions(json.RawMessage(`{"pins":["` + hex.EncodeToString(pin[:]) + `"]}`))
	if err != nil || ask(e, o) != nil {
		t.Errorf("pins from the options: %v", err)
	}
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}))
	raw, _ := json.Marshal(map[string]any{"ca": ca})
	if o, err = TLSOptions(raw); err != nil || ask(e, o) != nil {
		t.Errorf("an authority from the options: %v", err)
	}
	for _, bad := range []string{`{"pins":["xyz"]}`, `{"ca":"nothing"}`, `{"ech":{"a":"%%"}}`, `{"fragment":"yes"}`, `{"fingerprint":"safari","ech":{"a":"AAAAAAAA"}}`} {
		if _, err := TLSOptions(json.RawMessage(bad)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
	if o, err := TLSOptions(nil); err != nil || o.Fragment == nil || *o.Fragment != tlsfrag.Default {
		t.Errorf("by default: %+v, %v", o, err)
	}
	if o, err := TLSOptions(json.RawMessage(`{"fragment":false}`)); err != nil || o.Fragment != nil {
		t.Errorf("without pieces: %+v, %v", o, err)
	}
}

// A resolver over TLS behind a censor that reads the name: reached with
// the ClientHello in pieces, and with Encrypted ClientHello, where the name
// is not in the clear at all; not reached with the name in the clear in
// one piece.
func TestPastACensorOfResolverNames(t *testing.T) {
	cert, roots := testCertificate(t)
	// The resolver, with an ECH key for "public.example".
	echKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	config := echConfig(1, echKey.PublicKey().Bytes(), "public.example")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &streamResolver{}
	inner := make(chan string, 8)
	r.ln = tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"},
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: echKey.Bytes(), SendAsRetry: true}},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			inner <- hello.ServerName
			return nil, nil
		},
	})
	go r.serve()
	t.Cleanup(func() { r.ln.Close() })

	censored := nameCensor(t, ln.Addr().String(), "dns.example")
	ap, _ := netip.ParseAddrPort(censored)
	e := Endpoint{Scheme: SchemeTLS, Addr: ap, Host: "dns.example"}
	if err := ask(e, Options{Roots: roots}); err == nil {
		t.Error("the name in the clear, in one piece, got past the censor")
	}
	if err := ask(e, Options{Roots: roots, Fragment: &tlsfrag.Default}); err != nil {
		t.Errorf("in pieces: %v", err)
	}
	list := binary.BigEndian.AppendUint16(nil, uint16(len(config)))
	list = append(list, config...)
	for _, fp := range []Fingerprint{FingerprintChrome, FingerprintFirefox, FingerprintGo} {
		for len(inner) > 0 {
			<-inner
		}
		o, err := TLSOptions(json.RawMessage(`{"fragment":false,"fingerprint":"` + string(fp) + `","ech":{"DNS.example":"` + base64.StdEncoding.EncodeToString(list) + `"}}`))
		if err != nil {
			t.Fatal(err)
		}
		o.Roots = roots
		if err := ask(e, o); err != nil {
			t.Errorf("%s, with ECH: %v", fp, err)
			continue
		}
		if got := <-inner; got != "dns.example" {
			t.Errorf("%s: the resolver was asked for %q", fp, got)
		}
	}
	// Safari's hello has no place for it: refused, not sent as no server
	// can read it.
	if err := ask(e, Options{Roots: roots, Fingerprint: FingerprintSafari, ECH: map[string][]byte{"dns.example": list}}); err == nil || !strings.Contains(err.Error(), "safari") {
		t.Errorf("as Safari, with ECH: %v", err)
	}
}

// echConfig returns an ECHConfig (draft-ietf-tls-esni) for an X25519 key,
// HKDF-SHA256 and AES-128-GCM.
func echConfig(id uint8, public []byte, publicName string) []byte {
	var c []byte
	c = append(c, id)
	c = binary.BigEndian.AppendUint16(c, 0x0020) // DHKEM(X25519, HKDF-SHA256)
	c = binary.BigEndian.AppendUint16(c, uint16(len(public)))
	c = append(c, public...)
	c = binary.BigEndian.AppendUint16(c, 4)
	c = binary.BigEndian.AppendUint16(c, 0x0001) // HKDF-SHA256
	c = binary.BigEndian.AppendUint16(c, 0x0001) // AES-128-GCM
	c = append(c, 32)                            // maximum name length
	c = append(c, byte(len(publicName)))
	c = append(c, publicName...)
	c = binary.BigEndian.AppendUint16(c, 0) // no extensions
	out := binary.BigEndian.AppendUint16(nil, 0xfe0d)
	out = binary.BigEndian.AppendUint16(out, uint16(len(c)))
	return append(out, c...)
}
