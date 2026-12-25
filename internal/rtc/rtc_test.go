// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sort"
	"testing"
	"time"
)

type testServer struct {
	creds Credentials
	peer  Peer
	addr  net.Addr
	pc    *capturing
}

func startServer(t *testing.T) *testServer {
	t.Helper()
	return startServerWith(t, func(_ context.Context, c net.Conn) {
		defer c.Close()
		io.Copy(c, c)
	})
}

func startServerWith(t *testing.T, handle func(context.Context, net.Conn)) *testServer {
	t.Helper()
	cert, err := NewCertificate(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := ParseFingerprint(Fingerprint(cert.Certificate[0]))
	creds := NewCredentials()
	raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc := &capturing{PacketConn: raw}
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{Credentials: creds, Certificate: cert, Handle: handle}
	go srv.Serve(ctx, pc)
	t.Cleanup(func() {
		cancel()
		raw.Close()
	})
	return &testServer{creds: creds, peer: Peer{Credentials: creds, Fingerprint: fp}, addr: raw.LocalAddr(), pc: pc}
}

func dialTest(t *testing.T, s *testServer, p Peer) (*Stream, error) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return Dial(ctx, pc, s.addr, p)
}

func TestAClientReachesTheServer(t *testing.T) {
	s := startServer(t)
	c, err := dialTest(t, s, s.peer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	data := make([]byte, 3<<20)
	rand.Read(data)
	go c.Write(data)
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	got := make([]byte, len(data))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what went")
	}
}

// What is handed on of a peer runs under what the server does, not under the
// peer: a session that began over one goes on over another way once that peer is
// gone.
func TestASessionOutlivesThePeerItBeganWith(t *testing.T) {
	under := make(chan context.Context, 1)
	s := startServerWith(t, func(ctx context.Context, c net.Conn) {
		defer c.Close()
		under <- ctx
		io.Copy(c, c)
	})
	c, err := dialTest(t, s, s.peer)
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	ctx := <-under
	c.Close()
	select {
	case <-ctx.Done():
		t.Error("what was handed on ended with its peer")
	case <-time.After(time.Second):
	}
}

func TestAnotherServerIsRefused(t *testing.T) {
	s := startServer(t)
	p := s.peer
	p.Fingerprint[0] ^= 1
	c, err := dialTest(t, s, p)
	if err == nil {
		c.Close()
		t.Fatal("a server with another certificate was taken")
	}
	if !errors.Is(err, ErrNotTheServer) {
		t.Fatalf("got %v, want %v", err, ErrNotTheServer)
	}
}

func TestNoAnswerWithoutThePassword(t *testing.T) {
	s := startServer(t)
	p := s.peer
	p.Credentials.Pwd = NewCredentials().Pwd
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if c, err := Dial(ctx, pc, s.addr, p); err == nil {
		c.Close()
		t.Fatal("checks signed with another password were answered")
	}

	// Nor does DTLS from an address that has not passed a check.
	c, err := dialTest(t, s, s.peer)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.pc.mu.Lock()
	hello := s.pc.dtls[0]
	s.pc.mu.Unlock()
	pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pc.WriteTo(hello, s.addr)
	pc.SetReadDeadline(time.Now().Add(time.Second))
	if n, _, err := pc.ReadFrom(make([]byte, 2048)); err == nil {
		t.Fatalf("an unchecked hello got %d bytes back", n)
	}
}

// helloOf reassembles the first ClientHello in datagrams, and says how
// its records were marked and how big its first datagram is.
func helloOf(t *testing.T, raw [][]byte) (msg []byte, versions []string, first int) {
	t.Helper()
	frags := map[int][]byte{}
	total := 0
	for i, dg := range raw {
		for j := 0; j+13 <= len(dg); {
			n := int(dg[j+11])<<8 | int(dg[j+12])
			body := dg[j+13 : j+13+n]
			if dg[j] == 22 && body[0] == 1 && body[4] == 0 && body[5] == 0 {
				if i == 0 {
					first = len(dg)
				}
				total = int(body[1])<<16 | int(body[2])<<8 | int(body[3])
				off := int(body[6])<<16 | int(body[7])<<8 | int(body[8])
				frags[off] = body[12:]
				versions = append(versions, string([]byte{dg[j+1], dg[j+2]}))
			}
			j += 13 + n
		}
	}
	offs := make([]int, 0, len(frags))
	for o := range frags {
		offs = append(offs, o)
	}
	sort.Ints(offs)
	for _, o := range offs {
		msg = append(msg, frags[o]...)
	}
	if len(msg) != total || total == 0 {
		t.Fatalf("the hello is %d bytes of %d", len(msg), total)
	}
	return msg, versions, first
}

// TestTheHelloIsChromes checks the client's DTLS hello against what
// Chrome 158 sends.
func TestTheHelloIsChromes(t *testing.T) {
	s := startServer(t)
	c, err := dialTest(t, s, s.peer)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	s.pc.mu.Lock()
	raw := append([][]byte(nil), s.pc.dtls...)
	s.pc.mu.Unlock()
	msg, versions, first := helloOf(t, raw)
	for _, v := range versions {
		if v != "\xfe\xff" {
			t.Errorf("a hello record is marked %x, not DTLS 1.0", v)
		}
	}
	if first != 1200 {
		t.Errorf("the first datagram is %d bytes, not 1200", first)
	}
	j := 2 + 32
	j += 1 + int(msg[j]) // session
	j += 1 + int(msg[j]) // cookie
	n := int(msg[j])<<8 | int(msg[j+1])
	suites := msg[j+2 : j+2+n]
	want := []byte{0x13, 1, 0x13, 2, 0x13, 3, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8, 0xc0, 0x09, 0xc0, 0x13, 0xc0, 0x0a, 0xc0, 0x14, 0, 0x9c, 0, 0x2f, 0, 0x35}
	if !bytes.Equal(suites, want) {
		t.Errorf("suites %x, want %x", suites, want)
	}
	j += 2 + n
	j += 1 + int(msg[j]) // compression
	j += 2
	sizes := map[int]int{}
	for j < len(msg) {
		kind := int(msg[j])<<8 | int(msg[j+1])
		l := int(msg[j+2])<<8 | int(msg[j+3])
		sizes[kind] = l
		j += 4 + l
	}
	wantSizes := map[int]int{0x2d: 2, 0x0a: 10, 0x33: 1258, 0x0e: 9, 0x17: 0, 0x2b: 5, 0x0b: 2, 0xff01: 1, 0x0d: 20}
	if len(sizes) != len(wantSizes) {
		t.Errorf("extensions %v, want %v", sizes, wantSizes)
	}
	for k, v := range wantSizes {
		if sizes[k] != v {
			t.Errorf("extension %04x is %d bytes, want %d", k, sizes[k], v)
		}
	}
	if len(msg) != 1413 {
		t.Errorf("the hello is %d bytes, Chrome's 1413", len(msg))
	}
}
