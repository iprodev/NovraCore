// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/ingress"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// withDatagrams is a profile whose chain ends in the stand-in exit of a name, which
// carries datagrams.
func withDatagrams(id, exit string) config.Profile {
	options, _ := json.Marshal(map[string]any{"type": "fake", "name": exit, "packets": true})
	return config.Profile{Schema: config.SchemaVersion, ID: id, Name: id, Chains: []config.Chain{{
		Exit: config.Stage{Type: "fake", Options: options}, Carrier: config.Stage{Type: "direct"},
	}}}
}

// phonePort is a port of an application's that outlives the device its datagrams went
// into, as on a phone: without the device none comes, and those sent are lost.
type phonePort struct {
	net.PacketConn
	once   sync.Once
	closed chan struct{}
}

func (p *phonePort) ReadFrom(b []byte) (int, net.Addr, error) {
	n, from, err := p.PacketConn.ReadFrom(b)
	if errors.Is(err, io.EOF) {
		<-p.closed
	}
	return n, from, err
}

func (p *phonePort) WriteTo(b []byte, to net.Addr) (int, error) {
	if _, err := p.PacketConn.WriteTo(b, to); err != nil && strings.Contains(err.Error(), "refused") {
		return 0, err // word of an earlier datagram, as systems give it
	}
	return len(b), nil
}

func (p *phonePort) Close() error {
	p.once.Do(func() { close(p.closed) })
	return p.PacketConn.Close()
}

// Sites that applications open over QUIC by their addresses go where the rules for their
// names say: through the tunnel, through another profile's, or nowhere, of which the
// application hears at once; the rest directly. A connection that goes on from another port
// stays on its way, in a later session too; where some went one way to the address and some
// another, it stays on its port.
func TestSitesOverQUICGoByTheirNames(t *testing.T) {
	// The site is at an address of this machine's that is not loopback: applications
	// send nothing for themselves into a device.
	var own net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
			own = ipnet.IP
		}
	}
	if own == nil {
		t.Skip("this machine has no IPv4 address but loopback")
	}
	site, err := testpeer.NewQUICSite(own, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer site.Close()
	w := testpeer.NewExits()
	w.ForwardPackets(site.Addr.String(), site.Addr.String())

	var apps *testpeer.Apps
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return named{apps.Device(), "test0"}, nil }
	})
	e.healthInterval = time.Hour
	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, DNS: []string{"tcp://198.51.100.99"}}
	settings.Routing = router.Config{Default: router.Direct, Rules: []router.Rule{
		{Domain: []string{"domain:tunnel.test"}, Action: router.Tunnel},
		{Domain: []string{"domain:office.test"}, Outbound: "office"},
		{Domain: []string{"domain:blocked.test"}, Action: router.Block},
	}}
	begin := func() {
		t.Helper()
		if apps, err = testpeer.NewApps(netip.MustParseAddr("192.168.1.1")); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { apps.Close() })
		err := e.Connect(context.Background(), withDatagrams("main", "m"), settings, ConnectOptions{Others: map[string]config.Profile{"office": withDatagrams("office", "o")}})
		if err != nil {
			t.Fatal(err)
		}
		await(t, e, StateConnected)
	}
	begin()

	port := func() net.PacketConn {
		t.Helper()
		conn, err := apps.DialContext(context.Background(), "udp", site.Addr.String())
		if err != nil {
			t.Fatal(err)
		}
		p := &phonePort{PacketConn: conn.(net.PacketConn), closed: make(chan struct{})}
		t.Cleanup(func() { p.Close() })
		return p
	}
	connect := func(name string) *quic.Conn {
		t.Helper()
		conn, err := site.Connect(port(), name, 10*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return conn
	}
	load := func(conn *quic.Conn, half func()) {
		t.Helper()
		if err := site.Load(conn, half); err != nil {
			t.Error(err)
		}
	}
	// came wants packets to have come from so many ports of each exit, "" for none.
	came := func(what string, want map[string]int) {
		t.Helper()
		got := map[string]int{}
		for _, p := range site.Ports() {
			got[w.PacketsFrom(p)]++
		}
		if !maps.Equal(got, want) {
			t.Errorf("%s: packets came from %v, want %v", what, got, want)
		}
	}

	for range 3 {
		for name, by := range map[string]string{"www.tunnel.test": "m", "www.office.test": "o"} {
			conn := connect(name)
			load(conn, nil)
			conn.CloseWithError(0, "")
			time.Sleep(50 * time.Millisecond)
			came(name, map[string]int{by: 1})
		}
	}
	refused := func(name string) {
		t.Helper()
		began := time.Now()
		if _, err := site.Connect(port(), name, 5*time.Second); err == nil || time.Since(began) > 2*time.Second {
			t.Errorf("%s: %v after %v; want to be told that it is refused", name, err, time.Since(began))
		}
		came(name, map[string]int{})
	}
	refused("www.blocked.test")

	// From here on one way is known to the address: the tunnel's (all flows are closed
	// or idle; those of the other profile are forgotten).
	e.quicWays = router.Ways[quicWay]{}
	conn := connect("www.tunnel.test")
	load(conn, func() {
		if err := site.GoOn(conn, port(), 5*time.Second); err != nil {
			t.Errorf("from another port: %v", err)
		}
	})
	came("another port", map[string]int{"m": 2})

	// The session ends, and another begins, with a device of its own.
	if err := e.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	site.Ports() // what the first session still carried
	begin()
	if err := site.GoOn(conn, port(), 5*time.Second); err != nil {
		t.Errorf("in another session: %v", err)
	}
	load(conn, nil)
	came("another session", map[string]int{"m": 1})

	// Another site at the same address, which no rule is for.
	other := connect("www.other.test")
	load(other, nil)
	load(conn, func() {
		if err := site.GoOn(conn, port(), time.Second); err == nil {
			t.Error("a connection went on that could have gone either way")
		}
	})
	came("either way", map[string]int{"m": 1, "": 1})

	// The other profile is lost: its sites are refused, and go nowhere else.
	w.Break("o", true)
	e.mu.Lock()
	others := e.others
	e.mu.Unlock()
	others.mu.Lock()
	if ch := others.sides["office"].out.set(nil); ch != nil {
		ch.Close()
	}
	others.mu.Unlock()
	conn.CloseWithError(0, "")
	other.CloseWithError(0, "")
	time.Sleep(50 * time.Millisecond)
	site.Ports()
	refused("www.office.test")
}

// What a flow of QUIC is refused for, and what only fails.
func TestRefusedQUIC(t *testing.T) {
	far, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	dst, _ := transport.ParseAddress(far.LocalAddr().String())
	rules, err := router.New(router.Config{Rules: []router.Rule{
		{Domain: []string{"full:direct.test"}, Action: router.Direct},
		{Domain: []string{"full:blocked.test"}, Action: router.Block},
		{Domain: []string{"full:main.test"}, Outbound: "main"},
		{Domain: []string{"full:gone.test"}, Outbound: "gone"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1e9, 0)
	ways := &router.Ways[quicWay]{Now: func() time.Time { return now }}
	dial := tunDialer{routed: &routed{router: rules, tunnel: newOutbound(), connected: "main", log: slog.New(slog.DiscardHandler), c: new(routeCounters), ways: ways}}

	open := func(seen ingress.Seen) (net.PacketConn, string) {
		conn, err := dial.DialPacket(context.Background(), dst, seen)
		refused := new(ingress.Refused)
		switch {
		case errors.As(err, &refused):
			return nil, fmt.Sprint("refused, ", transport.CodeOf(err))
		case err != nil:
			return nil, fmt.Sprint("failed, ", transport.CodeOf(err))
		}
		return conn, "open"
	}
	refusedCode, unreachable := fmt.Sprint("refused, ", transport.DialNotAllowed), fmt.Sprint(transport.DialNetworkUnreachable)
	goesOn := ingress.Seen{GoesOn: true}
	for _, tc := range []struct {
		what string
		seen ingress.Seen
		want string
	}{
		{"a blocked name", ingress.Seen{Name: "blocked.test", Protocol: "quic"}, refusedCode},
		{"a name for a profile that is not there", ingress.Seen{Name: "gone.test", Protocol: "quic"}, "refused, " + unreachable},
		{"a name for the connected profile, which is down", ingress.Seen{Name: "main.test", Protocol: "quic"}, "failed, " + unreachable},
		{"no rule, and the tunnel is down", ingress.Seen{Name: "other.test", Protocol: "quic"}, "failed, " + unreachable},
		{"QUIC without a name", ingress.Seen{Protocol: "quic"}, "failed, " + unreachable},
		{"a connection that goes on, of which nothing is known", goesOn, "failed, " + unreachable},
		{"a blocked name, not over QUIC", ingress.Seen{Name: "blocked.test"}, fmt.Sprint("failed, ", transport.DialNotAllowed)},
	} {
		if _, got := open(tc.seen); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.what, got, tc.want)
		}
	}

	// What failed has no way that another flow would go.
	if _, n := ways.Of("", netip.MustParseAddrPort(dst.String())); n != 0 {
		t.Errorf("%d ways are known of flows that never opened", n)
	}
	conn, got := open(ingress.Seen{Name: "direct.test", Protocol: "quic"})
	if got != "open" {
		t.Fatalf("directly: %s", got)
	}
	on, got := open(goesOn)
	if got != "open" {
		t.Errorf("a connection that goes on: %s", got)
	}
	// A socket nothing comes on is waited for without a buffer, through this one too.
	if _, ok := conn.(transport.DatagramWaiter); !ok {
		t.Error("the socket cannot tell that a datagram has come")
	}
	on.Close()
	conn.Close()
	conn.Close()
	now = now.Add(4 * time.Minute)
	if on, got = open(goesOn); got != "open" {
		t.Errorf("a connection that goes on after four minutes: %s", got)
	} else {
		on.Close()
	}
	now = now.Add(6 * time.Minute)
	if _, got = open(goesOn); got != "failed, "+unreachable {
		t.Errorf("a connection that goes on after six minutes: %s", got)
	}
}
