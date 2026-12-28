// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// quicSite is a site over QUIC, reached through the tunnel.
type quicSite struct{ *testpeer.QUICSite }

func newQUICSite(t *testing.T, size int) quicSite {
	t.Helper()
	s, err := testpeer.NewQUICSite(net.IPv4(127, 0, 0, 1), size)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return quicSite{s}
}

// came returns how many ports packets came from since the last time: those of the
// proxy's sockets, and others.
func (s quicSite) came(proxy *countingPackets) (proxied, direct int) {
	for _, port := range s.Ports() {
		if proxy.has(port) {
			proxied++
		} else {
			direct++
		}
	}
	return proxied, direct
}

// open opens a port to the site through the tunnel.
func (s quicSite) open(t *testing.T, ch *chain.Chain) net.PacketConn {
	t.Helper()
	pd, ok := ch.PacketDialer()
	if !ok {
		t.Fatal("the chain carries no datagrams")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pc, err := pd.DialPacket(ctx, transport.AddressFromAddrPort(s.Addr.AddrPort()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	return pc
}

// connect is a browser's connection to the site under a name.
func (s quicSite) connect(t *testing.T, ch *chain.Chain, name string, within time.Duration) (*quic.Conn, error) {
	t.Helper()
	return s.Connect(s.open(t, ch), name, within)
}

// load loads the site's body over a connection; at half of it, half is called.
func (s quicSite) load(t *testing.T, conn *quic.Conn, half func()) {
	t.Helper()
	if err := s.Load(conn, half); err != nil {
		t.Errorf("load: %v", err)
	}
}

// goOn has a connection go on from another port, and returns whether that was answered.
func (s quicSite) goOn(t *testing.T, ch *chain.Chain, conn *quic.Conn, within time.Duration) bool {
	t.Helper()
	err := s.GoOn(conn, s.open(t, ch), within)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("another path: %v", err)
	}
	return err == nil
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
