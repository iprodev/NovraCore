// SPDX-License-Identifier: AGPL-3.0-or-later

package tlsfrag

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
	"strings"
	"sync"
	"testing"
	"time"

	utls "github.com/refraction-networking/utls"
)

func serverCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// seen keeps what a connection read, read by read.
type seen struct {
	net.Conn
	mu    sync.Mutex
	reads [][]byte
}

func (s *seen) Read(b []byte) (int, error) {
	n, err := s.Conn.Read(b)
	if n > 0 {
		s.mu.Lock()
		s.reads = append(s.reads, bytes.Clone(b[:n]))
		s.mu.Unlock()
	}
	return n, err
}

// A ClientHello goes out in records of the sizes asked for, each in a
// write of its own, the first ending inside the server name; a server
// reads it whole, and the rest of the connection is untouched.
func TestAClientHelloInPieces(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const name = "consumer-masque.cloudflareclient.com"
	got := make(chan string, 1)
	var raw *seen
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		raw = &seen{Conn: c}
		s := tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{serverCert(t)}})
		if err := s.Handshake(); err != nil {
			got <- "handshake: " + err.Error()
			return
		}
		line := make([]byte, 5)
		io.ReadFull(s, line)
		s.Write([]byte("hello"))
		got <- s.ConnectionState().ServerName + " " + string(line)
		s.Close()
	}()

	dial := Dialer(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}, Fragment{MinSize: 20, MaxSize: 30, MinDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond})
	conn, err := dial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(conn, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("hello"))
	answer := make([]byte, 5)
	if _, err := io.ReadFull(c, answer); err != nil || string(answer) != "hello" {
		t.Fatalf("after the handshake: %q, %v", answer, err)
	}
	if g := <-got; g != name+" hello" {
		t.Fatalf("the server saw %q", g)
	}
	c.Close()

	// What the server read first: records of the ClientHello, each of at
	// most 30 bytes, the first ending inside the name.
	raw.mu.Lock()
	defer raw.mu.Unlock()
	all := bytes.Join(raw.reads, nil)
	var sizes []int
	var hello []byte
	for p := all; len(p) >= 5 && p[0] == 0x16; {
		n := int(binary.BigEndian.Uint16(p[3:5]))
		sizes = append(sizes, n)
		hello = append(hello, p[5:5+n]...)
		p = p[5+n:]
		if len(hello) >= 4 && len(hello) >= 4+int(hello[1])<<16|int(hello[2])<<8|int(hello[3]) {
			break
		}
	}
	if len(sizes) < 5 {
		t.Fatalf("the ClientHello came in %d records: %v", len(sizes), sizes)
	}
	first := hello[:sizes[0]]
	if i := bytes.Index(hello, []byte(name)); i < 0 || i >= len(first) || i+len(name) <= len(first) {
		t.Errorf("the first record (%d bytes) does not end inside the name", sizes[0])
	}
	for i, n := range sizes[1:] {
		if n > 30 {
			t.Errorf("record %d has %d bytes", i+1, n)
		}
	}
	if len(raw.reads) < 3 {
		t.Errorf("the server read it in %d reads", len(raw.reads))
	}
}

// What is not a ClientHello, and what comes after one, is written as it is.
func TestOnlyTheClientHello(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := Client(a, Default)
	go c.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
	buf := make([]byte, 100)
	n, _ := b.Read(buf)
	if !strings.HasPrefix(string(buf[:n]), "GET / HTTP/1.1") {
		t.Errorf("read %q", buf[:n])
	}
	for _, bad := range []Fragment{{MinSize: 0, MaxSize: 10}, {MinSize: 10, MaxSize: 5}, {MinSize: 1, MaxSize: MaxSize + 1}, {MinSize: 1, MaxSize: 1, MaxDelay: time.Second}} {
		if bad.Validate() == nil {
			t.Errorf("%+v was taken", bad)
		}
	}
	if err := Default.Validate(); err != nil {
		t.Error(err)
	}
}

// In pieces of 1 to 4 bytes only as far as the end of the server name, a
// ClientHello of a size Go sends (about 1.5 kB) goes out in under a
// second, with no record holding the name whole, and the rest in one
// record; the server reads it as it was. Options say the same.
func TestTinyPiecesOnlyThroughTheName(t *testing.T) {
	const name = "consumer-masque.cloudflareclient.com"
	a, b := net.Pipe()
	defer b.Close()
	var mu sync.Mutex
	var hello []byte
	read := make(chan struct{})
	go func() {
		defer close(read)
		buf := make([]byte, 8192)
		for {
			n, err := b.Read(buf)
			mu.Lock()
			hello = append(hello, buf[:n]...)
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	tiny := Fragment{MinSize: 1, MaxSize: 4, MinDelay: 5 * time.Millisecond, MaxDelay: 15 * time.Millisecond, NameOnly: true}
	c := tls.Client(Client(a, tiny), &tls.Config{ServerName: name, InsecureSkipVerify: true})
	c.SetDeadline(time.Now().Add(5 * time.Second))
	began := time.Now()
	go func() {
		c.Handshake()
	}()
	// The ClientHello is all written when its last record is in.
	var sizes []int
	var whole []byte
	deadline := time.Now().Add(4 * time.Second)
	for {
		time.Sleep(5 * time.Millisecond)
		sizes, whole = nil, nil
		mu.Lock()
		p := bytes.Clone(hello)
		mu.Unlock()
		for len(p) >= 5 && p[0] == 0x16 && len(p) >= 5+int(binary.BigEndian.Uint16(p[3:5])) {
			n := int(binary.BigEndian.Uint16(p[3:5]))
			sizes = append(sizes, n)
			whole = append(whole, p[5:5+n]...)
			p = p[5+n:]
		}
		if len(whole) >= 4 && len(whole) >= 4+(int(whole[1])<<16|int(whole[2])<<8|int(whole[3])) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the ClientHello was not all written in 4 s: %d bytes in %d records", len(whole), len(sizes))
		}
	}
	took := time.Since(began)
	a.Close()
	<-read
	if took > time.Second {
		t.Errorf("writing it took %v", took)
	}
	i := bytes.Index(whole, []byte(name))
	if i < 0 {
		t.Fatal("no name in the ClientHello")
	}
	ext, _, end := NameAt(whole)
	at := 0
	for k, n := range sizes {
		if at <= i && i+len(name) <= at+n {
			t.Errorf("record %d (%d bytes) holds the name whole", k, n)
		}
		if at < end && at+n > ext && n > 4 {
			t.Errorf("record %d of %d bytes holds part of the name's extension", k, n)
		}
		at += n
	}
	if len(sizes) > 2+(end-ext) {
		t.Errorf("%d records for a name's extension of %d bytes", len(sizes), end-ext)
	}
	if last := sizes[len(sizes)-1]; len(whole) < 1000 || last < len(whole)-(i+len(name))-4 {
		t.Errorf("after the name, %d bytes left in records %v", len(whole)-(i+len(name)), sizes[len(sizes)-3:])
	}
	t.Logf("%d bytes in %d records, %v", len(whole), len(sizes), took.Round(time.Millisecond))

	f, err := Parse([]byte(`{"size": [1, 4], "delay_ms": [5, 15], "name_only": true}`), nil)
	if err != nil || *f != tiny {
		t.Errorf("parsed %+v, %v", f, err)
	}
}

// A browser's ClientHello has its extensions in another order each time,
// so the name may be anywhere in it: wherever it is, only its extension
// goes in tiny pieces, and the rest in a record before and one after.
func TestTinyPiecesWhereverTheNameIs(t *testing.T) {
	tiny := Fragment{MinSize: 1, MaxSize: 4, MinDelay: 5 * time.Millisecond, MaxDelay: 15 * time.Millisecond, NameOnly: true}
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	late, most := 0, 0
	for range 40 {
		u := utls.UClient(a, &utls.Config{ServerName: "direct.example.com", NextProtos: []string{"h2", "http/1.1"}}, utls.HelloChrome_Auto)
		if err := u.BuildHandshakeState(); err != nil {
			t.Fatal(err)
		}
		hello := u.HandshakeState.Hello.Raw
		ext, _, end := NameAt(hello)
		if ext == 0 {
			t.Fatal("no name found in a browser's ClientHello")
		}
		if end > len(hello)/2 {
			late++
		}
		pieces, err := tiny.split(append(header(recordHandshake, []byte{3, 1}, len(hello)), hello...))
		if err != nil {
			t.Fatal(err)
		}
		var whole []byte
		at := 0
		for k, p := range pieces {
			n := int(binary.BigEndian.Uint16(p[3:5]))
			if len(p) != recordHeader+n || p[0] != recordHandshake {
				t.Fatalf("record %d is not a whole handshake record", k)
			}
			if at < end && at+n > ext && n > 4 {
				t.Errorf("record %d of %d bytes holds part of the name's extension (%d to %d)", k, n, ext, end)
			}
			whole = append(whole, p[recordHeader:]...)
			at += n
		}
		if !bytes.Equal(whole, hello) {
			t.Fatal("the records do not make the ClientHello")
		}
		if len(pieces) > 2+(end-ext) {
			t.Errorf("%d records for a name's extension of %d bytes", len(pieces), end-ext)
		}
		most = max(most, len(pieces))
	}
	if late == 0 {
		t.Log("the name was never in the second half: the test shows less than it could")
	}
	t.Logf("the name late in %d of 40; at most %d records", late, most)
}

// A name is cut in the middle of the label that was registered, so that its domain
// is whole in neither piece, however long what is ahead of it is.
func TestANameIsCutInItsDomain(t *testing.T) {
	for name, want := range map[string]string{
		"example.com":                          "exa|mple.com",
		"a.b.example.com":                      "a.b.exa|mple.com",
		"a-long-name-for-one-of-many.short.ir": "a-long-name-for-one-of-many.sh|ort.ir",
		"www.example.co.uk":                    "www.exa|mple.co.uk",
		"x.com":                                "x.|com",
		"cdn.x.com":                            "cdn.x.|com",
		"ab.example.workers.dev":               "ab.example.wor|kers.dev", // workers.dev may be what is stopped
		"cdn.lab.test":                         "cdn.la|b.test",
		"WWW.EXAMPLE.CO.UK":                    "WWW.EXA|MPLE.CO.UK",
		"co.uk":                                "co|.uk",
		"localhost":                            "loca|lhost",
	} {
		if at := middle(name); at <= 0 || at >= len(name) || name[:at]+"|"+name[at:] != want {
			t.Errorf("%s is cut at %d, want %s", name, at, want)
		}
	}
}
