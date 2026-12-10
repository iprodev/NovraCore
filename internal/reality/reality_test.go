// SPDX-License-Identifier: AGPL-3.0-or-later

package reality

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/tlsfrag"
)

// sent returns the hello a browser's handshake sends, sealed for the
// server's key, as it comes on the wire, cut into pieces if frag.
func sent(t *testing.T, server *ecdh.PublicKey, fp carrier.Fingerprint, frag bool) (wire []byte, key []byte) {
	t.Helper()
	near, far := net.Pipe()
	defer far.Close()
	var raw net.Conn = near
	if frag {
		raw = tlsfrag.Client(near, tlsfrag.Default)
	}
	conn, err := carrier.BrowserConn(raw, &utls.Config{ServerName: "www.example.com", InsecureSkipVerify: true}, fp, nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err = SealHello(conn, server, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	hello := conn.HandshakeState.Hello
	go conn.Handshake()
	far.SetDeadline(time.Now().Add(5 * time.Second))
	got, h, err := ReadHello(far)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(h.Raw, hello.Raw) {
		t.Fatal("the hello read is not the hello sent")
	}
	near.Close()
	return got, key
}

// A sealed hello is told by the server's key, and by nothing else; the
// rest of the hello is as the browser's.
func TestSealAndOpen(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	for _, c := range []struct {
		fp   carrier.Fingerprint
		frag bool
	}{{carrier.FingerprintChrome, false}, {carrier.FingerprintChrome, true}, {carrier.FingerprintFirefox, false}, {carrier.FingerprintSafari, true}} {
		wire, want := sent(t, priv.PublicKey(), c.fp, c.frag)
		_, h, err := ReadHello(bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		if h.ServerName != "www.example.com" || len(h.SessionID) != 32 || len(h.X25519Shares()) == 0 {
			t.Fatalf("%s: the hello: %q, %d, %d shares", c.fp, h.ServerName, len(h.SessionID), len(h.X25519Shares()))
		}
		opened := false
		for _, share := range h.X25519Shares() {
			pub, _ := ecdh.X25519().NewPublicKey(share)
			shared, _ := priv.ECDH(pub)
			key, _ := AuthKey(shared, h.Random)
			if at, err := Open(h.Raw, h.Random, key); err == nil {
				opened = true
				if !bytes.Equal(key, want) || time.Since(at) > time.Minute {
					t.Errorf("%s: key or time wrong", c.fp)
				}
			}
			// Another server's key opens nothing.
			shared, _ = other.ECDH(pub)
			key, _ = AuthKey(shared, h.Random)
			if _, err := Open(h.Raw, h.Random, key); err == nil {
				t.Errorf("%s: another key opened the note", c.fp)
			}
		}
		if !opened {
			t.Errorf("%s: the note did not open", c.fp)
		}
		// A changed byte anywhere in the hello and it does not open.
		for _, at := range []int{10, 60, len(h.Raw) - 5} {
			bad := append([]byte(nil), h.Raw...)
			bad[at] ^= 1
			if _, err := Open(bad, h.Random, want); err == nil {
				t.Errorf("%s: a hello changed at %d opened", c.fp, at)
			}
		}
	}
	if CertSerial([]byte("k"), []byte("spki")).Cmp(CertSerial([]byte("k"), []byte("spki2"))) == 0 {
		t.Error("the serials of two keys are the same")
	}
}

// What is not a TLS hello is said to be so, with what was read.
func TestNotAHello(t *testing.T) {
	for name, b := range map[string][]byte{
		"http":      []byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
		"not hello": {22, 3, 1, 0, 4, 2, 0, 0, 0},
		"too big":   {22, 3, 1, 0xff, 0xff},
	} {
		read, _, err := ReadHello(bytes.NewReader(b))
		if err == nil || len(read) == 0 || !bytes.Equal(read, b[:len(read)]) {
			t.Errorf("%s: %v, read %d", name, err, len(read))
		}
	}
}
