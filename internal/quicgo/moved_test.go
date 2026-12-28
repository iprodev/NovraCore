package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// (This file is Novra's.)

// openController lets everything go, and counts how many there were.
type openController struct{ sent *atomic.Int64 }

func (c openController) Sent(now time.Duration, _, _ int) PacketMark {
	c.sent.Add(1)
	return PacketMark{SentAt: now}
}
func (openController) NothingToSend(time.Duration)            {}
func (openController) Acked(PacketMark, int)                  {}
func (openController) Lost(PacketMark, int)                   {}
func (openController) Told(time.Duration, time.Duration, int) {}
func (openController) Window() int                            { return 64 << 10 }
func (openController) MaySend(time.Duration) bool             { return true }
func (openController) NextSend() time.Duration                { return 0 }
func (openController) SetPacketSize(int)                      {}

// nat passes one client's packets on to a server from a socket of its own, which can be
// changed for another.
type nat struct {
	t      *testing.T
	in     *net.UDPConn
	server *net.UDPAddr

	mu     sync.Mutex
	client net.Addr
	out    *net.UDPConn
}

func newNAT(t *testing.T, server net.Addr) *nat {
	in, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	n := &nat{t: t, in: in, server: server.(*net.UDPAddr)}
	n.from("127.0.0.1")
	t.Cleanup(func() { in.Close(); n.out.Close() })
	go func() {
		buf := make([]byte, 2000)
		for {
			k, addr, err := in.ReadFrom(buf)
			if err != nil {
				return
			}
			n.mu.Lock()
			n.client = addr
			n.out.WriteTo(buf[:k], n.server)
			n.mu.Unlock()
		}
	}()
	return n
}

// from has what comes now go on from another port, of the address ip. What still comes to the
// one before is passed on.
func (n *nat) from(ip string) {
	out, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(ip)})
	if err != nil {
		n.t.Skipf("no socket at %s: %v", ip, err)
	}
	n.mu.Lock()
	n.out = out
	n.mu.Unlock()
	go func() {
		buf := make([]byte, 2000)
		for {
			k, _, err := out.ReadFrom(buf)
			if err != nil {
				return
			}
			n.mu.Lock()
			client := n.client
			n.mu.Unlock()
			n.in.WriteTo(buf[:k], client)
		}
	}()
}

func certificateFor(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t.test"}, NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"t.test"}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// A client behind another port of the same address is on the same path: its server's control
// goes on, and so does what is under way. Behind another address it is on another path, and
// one that knows nothing yet is made for it.
func TestAPortAndAnAddressThatChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var made, sent atomic.Int64
	conf := &Config{NewCongestionController: func() CongestionController {
		made.Add(1)
		return openController{&sent}
	}}
	ln, err := ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificateFor(t)}, NextProtos: []string{"t"}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept(ctx)
		if err != nil {
			return
		}
		str, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		buf := make([]byte, 32<<10)
		for {
			if _, err := str.Write(buf); err != nil {
				return
			}
		}
	}()
	n := newNAT(t, ln.Addr())
	conn, err := DialAddr(ctx, n.in.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true, ServerName: "t.test", NextProtos: []string{"t"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := str.Write([]byte("go")); err != nil {
		t.Fatal(err)
	}
	take := func(what string) {
		t.Helper()
		str.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.CopyN(io.Discard, str, 4<<20); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	take("before anything changed")
	for range 3 {
		n.from("127.0.0.1")
		take("from another port")
	}
	if got := made.Load(); got != 1 {
		t.Errorf("%d were made, the port alone having changed", got)
	}
	before := sent.Load()
	n.from("127.0.0.2")
	take("from another address")
	if got := made.Load(); got != 2 {
		t.Errorf("%d were made, the address having changed", got)
	}
	if sent.Load() == before {
		t.Error("the one made for the other path is told of nothing")
	}
}
