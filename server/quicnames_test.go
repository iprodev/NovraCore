// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// quicSite is a site over QUIC that sends body on every stream, and keeps the port each
// packet came from.
type quicSite struct {
	net.PacketConn
	addr *net.UDPAddr
	body []byte

	mu    sync.Mutex
	ports map[int]int
}

func (s *quicSite) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := s.PacketConn.ReadFrom(p)
	if err == nil {
		s.mu.Lock()
		s.ports[from.(*net.UDPAddr).Port]++
		s.mu.Unlock()
	}
	return n, from, err
}

// came returns how many ports packets came from since the last time: those of the
// proxy's sockets, and others.
func (s *quicSite) came(proxy *countingPackets) (proxied, direct int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for port := range s.ports {
		if proxy.has(port) {
			proxied++
		} else {
			direct++
		}
	}
	clear(s.ports)
	return proxied, direct
}

func newQUICSite(t *testing.T, size int) *quicSite {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &quicSite{PacketConn: pc, addr: pc.LocalAddr().(*net.UDPAddr), body: make([]byte, size), ports: map[int]int{}}
	rand.Read(s.body)
	ln, err := quic.Listen(s, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); pc.Close() })
	go func() {
		for {
			conn, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() {
				for {
					st, err := conn.AcceptStream(context.Background())
					if err != nil {
						return
					}
					go func() { st.Write(s.body); st.Close() }()
				}
			}()
		}
	}()
	return s
}

// appPort is a UDP port of an application behind the tunnel: a flow to one address.
type appPort struct {
	net.PacketConn
	own, to *net.UDPAddr
}

func (p appPort) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	return n, p.to, err
}
func (p appPort) LocalAddr() net.Addr { return p.own }

// appPorts is how many were opened.
var appPorts int

// open opens a port to the site through the tunnel.
func (s *quicSite) open(t *testing.T, ch *chain.Chain) appPort {
	t.Helper()
	pd, ok := ch.PacketDialer()
	if !ok {
		t.Fatal("the chain carries no datagrams")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := pd.DialPacket(ctx, transport.AddressFromAddrPort(s.addr.AddrPort()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	appPorts++
	return appPort{pc, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: appPorts}, s.addr}
}

// connect is a browser's connection to the site under a name.
func (s *quicSite) connect(t *testing.T, ch *chain.Chain, name string, within time.Duration) (*quic.Conn, error) {
	t.Helper()
	p := s.open(t, ch)
	tr := &quic.Transport{Conn: p}
	t.Cleanup(func() { tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	return tr.Dial(ctx, s.addr, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{HandshakeIdleTimeout: within, KeepAlivePeriod: time.Second})
}

// load loads the site's body over a connection; at half of it, half is called.
func (s *quicSite) load(t *testing.T, conn *quic.Conn, half func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Errorf("load: %v", err)
		return
	}
	st.SetDeadline(time.Now().Add(30 * time.Second))
	st.Write([]byte("go"))
	st.Close()
	got := make([]byte, len(s.body))
	if _, err := io.ReadFull(st, got[:len(got)/2]); err != nil {
		t.Errorf("load, the first half: %v", err)
		return
	}
	if half != nil {
		half()
	}
	if _, err := io.ReadFull(st, got[len(got)/2:]); err != nil || !bytes.Equal(got, s.body) {
		t.Errorf("load, the second half: %v", err)
	}
}

// goOn has a connection go on from another port, and returns whether that was answered.
func (s *quicSite) goOn(t *testing.T, ch *chain.Chain, conn *quic.Conn, within time.Duration) bool {
	t.Helper()
	tr := &quic.Transport{Conn: s.open(t, ch)}
	t.Cleanup(func() { tr.Close() })
	path, err := conn.AddPath(tr)
	if err != nil {
		t.Errorf("another path: %v", err)
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := path.Probe(ctx); err != nil {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("another path: %v", err)
		}
		return false
	}
	if err := path.Switch(); err != nil {
		t.Errorf("another path: %v", err)
		return false
	}
	return true
}

// A site opened over QUIC goes where the rules for its name send it, though the client asks
// for its address: through a proxy, nowhere, or directly. A connection that goes on from
// another port stays on its way, also after the file was changed; where some went one way
// to the address and some another, it stays on its port.
func TestSitesOverQUICGoByTheirNames(t *testing.T) {
	packets := &countingPackets{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&socks5.Server{Dialer: &countingStreams{}, PacketDialer: packets}).Serve(ctx, ln)
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	routing := &Routing{
		Outbounds: []Outbound{
			{Tag: "pool", Type: OutboundSOCKS5, Servers: []string{ln.Addr().String()}},
			{Tag: "office", Type: OutboundHTTP, Servers: []string{ln.Addr().String()}},
		},
		Rules: []router.Rule{
			{DomainSuffix: []string{"pool.test"}, Outbound: "pool"},
			{DomainSuffix: []string{"office.test"}, Outbound: "office"},
			{Domain: []string{"full:nowhere.test"}, Outbound: OutboundBlock},
		},
	}
	ts := startServer(t, func(f *File) { f.Routing = routing })
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	ch, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()

	s := newQUICSite(t, 1<<20)
	// came wants packets to have come from so many ports of the proxy, or from any number
	// for -1, and so many others.
	came := func(what string, proxied, direct int) {
		t.Helper()
		if p, d := s.came(packets); proxied >= 0 && p != proxied || d != direct {
			t.Errorf("%s: packets came from %d ports of the proxy and %d others, want %d and %d", what, p, d, proxied, direct)
		}
	}
	for range 5 {
		conn, err := s.connect(t, ch, "www.pool.test", 10*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		s.load(t, conn, nil)
		conn.CloseWithError(0, "")
		time.Sleep(50 * time.Millisecond)
		came("a name for the proxy", 1, 0)
	}
	for what, name := range map[string]string{"blocked": "nowhere.test", "a proxy that carries no datagrams": "office.test"} {
		if _, err := s.connect(t, ch, name, 1500*time.Millisecond); err == nil {
			t.Errorf("%s: connected", what)
		}
		came(what, 0, 0)
	}

	// From another port, in the middle of a load.
	conn, err := s.connect(t, ch, "www.pool.test", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s.load(t, conn, func() {
		if !s.goOn(t, ch, conn, 5*time.Second) {
			t.Error("the connection did not go on from another port")
		}
	})
	came("another port", 2, 0)
	// A user is added: the routing is made anew, and the connection is the same.
	if _, err := ts.call("POST", "/api/users", map[string]string{"name": "bob"}, nil); err != nil {
		t.Fatal(err)
	}
	if !s.goOn(t, ch, conn, 5*time.Second) {
		t.Error("the connection did not go on from another port after the file was changed")
	}
	s.load(t, conn, nil)
	came("another port, after a change", -1, 0)

	// To another site at the same address no rule is for: directly. From then on it is not
	// known which way a connection that goes on went.
	other, err := s.connect(t, ch, "www.other.test", 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	s.load(t, other, nil)
	came("no rule", -1, 1) // the first connection is still there, and may say so
	s.load(t, conn, func() {
		if s.goOn(t, ch, conn, time.Second) {
			t.Error("a connection went on that could have gone either way")
		}
	})
	if p, d := s.came(packets); p != 1 || d > 1 {
		t.Errorf("a refused port: packets came from %d ports of the proxy and %d others", p, d)
	}

	// Of another device nothing is known: by the address, as ever.
	if link, err = ts.UserLink("bob"); err != nil {
		t.Fatal(err)
	}
	ch2, err := connect(t, link, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer ch2.Close()
	if !s.goOn(t, ch2, conn, 5*time.Second) {
		t.Error("another device's port was refused")
	}
	s.load(t, conn, nil)
	if _, d := s.came(packets); d == 0 {
		t.Error("another device's port went the way of the first's")
	}
}
