// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

// The keys of RFC 9001's sample (Appendix A.1).
func TestQUICInitialKeys(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	key, iv, hp, err := quicInitialKeys(dcid)
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string][]byte{
		"1f369613dd76d5467730efcbe3b1a22d": key,
		"fa044b2f42a3fd3b46fb255c":         iv,
		"9f50449e04a0e810283a1e9933adedd2": hp,
	} {
		if hex.EncodeToString(got) != name {
			t.Errorf("got %x, want %s", got, name)
		}
	}
}

// The QUIC packet that goes first is one a QUIC server takes for the
// start of a connection: it answers it.
func TestTheQUICNoiseIsQUIC(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"www.google.com"}, NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{"h3"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			if _, err := ln.Accept(context.Background()); err != nil {
				return
			}
		}
	}()

	packet, err := quicInitial("www.google.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) < 1200 || len(packet) > 1252 || packet[0]&0xc0 != 0xc0 || !IsNoise(packet) {
		t.Fatalf("a packet of %d bytes beginning with %x", len(packet), packet[0])
	}
	conn, err := net.DialUDP("udp", nil, ln.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	answer := make([]byte, 2048)
	n, err := conn.Read(answer)
	if err != nil {
		t.Fatalf("the QUIC server did not answer: %v", err)
	}
	// Its Initial, or a Retry: a long header of version 1.
	if answer[0]&0x80 == 0 || answer[1] != 0 || answer[2] != 0 || answer[3] != 0 || answer[4] != 1 {
		t.Errorf("the server answered %d bytes beginning %x", n, answer[:min(n, 8)])
	}
	// And it goes on with the handshake: a Handshake packet comes with
	// its Initial. A server that finds the transport parameters wrong
	// closes the connection in its Initial alone.
	if next := afterInitial(answer[:n]); len(next) == 0 || next[0]&0x80 == 0 || next[0]&0x30>>4 != 2 {
		t.Errorf("no Handshake packet after the server's Initial (%d bytes in all)", n)
	}

	// Each one is new.
	again, _ := quicInitial("www.google.com")
	if string(again[6:14]) == string(packet[6:14]) {
		t.Error("two packets with one connection ID")
	}
	// And it goes first in noise.
	var first []byte
	if err := (Noise{First: NoiseQUIC}).Send(context.Background(), func(b []byte) error {
		if first == nil {
			first = b
		}
		return nil
	}); err != nil || len(first) < 1200 || first[0]&0xc0 != 0xc0 {
		t.Errorf("the noise began with %d bytes: %v", len(first), err)
	}
}

// afterInitial returns what follows the long-header packet that begins b.
func afterInitial(b []byte) []byte {
	p := 5
	if len(b) < p+1 {
		return nil
	}
	p += 1 + int(b[p]) // destination connection ID
	if len(b) < p+1 {
		return nil
	}
	p += 1 + int(b[p]) // source connection ID
	token, k := readVarint(b[p:])
	p += k + int(token)
	length, k := readVarint(b[p:])
	p += k + int(length)
	if k == 0 || p > len(b) {
		return nil
	}
	return b[p:]
}

// readVarint reads a QUIC variable-length integer, and how many bytes it
// took; 0 bytes when there is none.
func readVarint(b []byte) (uint64, int) {
	if len(b) == 0 {
		return 0, 0
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n
}
