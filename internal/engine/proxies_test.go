// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
)

// The addresses of the device in these tests: on a Wi-Fi network, and on a mobile one; and that of
// another device. All of 127.0.0.0/8 is this machine's; for the engine 127.0.0.1 alone is.
var (
	onWiFi   = netip.MustParseAddr("127.0.0.5")
	onMobile = netip.MustParseAddr("127.0.0.9")
	another  = netip.MustParseAddr("127.0.0.77")
	itself   = netip.MustParseAddr("127.0.0.1")
)

func withAddresses(t *testing.T) *Engine {
	e := running(t, testpeer.NewExits(), func(cfg *Config) {
		cfg.Own = func() []OwnAddress {
			return []OwnAddress{{Addr: itself}, {Addr: onWiFi}, {Addr: onMobile, Mobile: true}}
		}
	})
	e.self.loop = func(a netip.Addr) bool { return a == itself }
	return e
}

func openSettings() config.Settings {
	s := settingsFor()
	s.SOCKS5 = config.SOCKS5Settings{Listen: "0.0.0.0:0", Open: true}
	s.HTTP = config.HTTPSettings{Listen: "0.0.0.0:0", Open: true}
	return s
}

func portOf(t *testing.T, addr string) uint16 {
	t.Helper()
	at, err := netip.ParseAddrPort(addr)
	if err != nil {
		t.Fatalf("a proxy at %q: %v", addr, err)
	}
	return at.Port()
}

func dialFrom(from, to netip.Addr, port uint16) (net.Conn, error) {
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(from, 0))}
	conn, err := d.Dial("tcp", netip.AddrPortFrom(to, port).String())
	if err == nil {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	return conn, err
}

// askProxy asks a proxy on conn for dst and returns whether it was given, with conn then a stream to it.
func askProxy(conn net.Conn, kind, dst string) (bool, error) {
	if kind == "HTTP" {
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", dst, dst)
		r := bufio.NewReader(conn)
		line, err := r.ReadString('\n')
		if err == nil {
			_, err = r.ReadString('\n')
		}
		return strings.Contains(line, " 200 "), err
	}
	host, port, _ := net.SplitHostPort(dst)
	p, _ := strconv.Atoi(port)
	msg := []byte{5, 1, 0, 5, 1, 0}
	if ip, err := netip.ParseAddr(host); err != nil {
		msg = append(append(msg, 3, byte(len(host))), host...)
	} else if ip.Is4() {
		msg = append(append(msg, 1), ip.AsSlice()...)
	} else {
		msg = append(append(msg, 4), ip.AsSlice()...)
	}
	conn.Write(append(msg, byte(p>>8), byte(p)))
	var head [6]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return false, err
	}
	_, err := io.CopyN(io.Discard, conn, int64(map[byte]int{1: 4, 4: 16}[head[5]]+2))
	return head[3] == 0, err
}

func echoes(conn net.Conn) bool {
	got := make([]byte, 5)
	conn.Write([]byte("novra"))
	_, err := io.ReadFull(conn, got)
	return err == nil && string(got) == "novra"
}

// Another device uses the proxies that are open without a word, at the address of the network
// around; what comes to the mobile network's address gets nothing; and through them another
// device does not reach this one, whatever the rules send directly, where its own programs do.
func TestOpenProxies(t *testing.T) {
	e := withAddresses(t)
	settings := openSettings()
	settings.Routing.Direct = []string{router.ListPrivate} // the rule for the network at home
	settings.Routing.Rules = []router.Rule{{IP: []string{"127.0.0.0/8", "::1", "0.0.0.0"}, DomainSuffix: []string{"localhost"}, Action: router.Direct}}
	if err := e.Connect(t.Context(), profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)

	var reached atomic.Int32
	own, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	go func() {
		for {
			conn, err := own.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			conn.Close()
		}
	}()
	ownPort := strconv.Itoa(own.Addr().(*net.TCPAddr).Port)

	for kind, port := range map[string]uint16{"HTTP": portOf(t, s.HTTP), "SOCKS5": portOf(t, s.SOCKS5)} {
		ask := func(from, to netip.Addr, dst string) (net.Conn, bool, error) {
			conn, err := dialFrom(from, to, port)
			if err != nil {
				return nil, false, err
			}
			t.Cleanup(func() { conn.Close() })
			ok, err := askProxy(conn, kind, dst)
			return conn, ok, err
		}
		for _, from := range []netip.Addr{another, itself} {
			if conn, ok, err := ask(from, onWiFi, "echo.test:80"); !ok || err != nil || !echoes(conn) {
				t.Errorf("%s from %v: %v, %v", kind, from, ok, err)
			}
		}
		if _, ok, err := ask(another, onMobile, "echo.test:80"); ok || err == nil {
			t.Errorf("%s at the mobile network's address: answered, %v", kind, ok)
		}
		for _, dst := range []string{"127.0.0.1", "localhost", "LocalHost.", "a.localhost", "127.0.0.5", "127.0.0.9", "0.0.0.0", "[::1]", "[::ffff:127.0.0.1]"} {
			if kind == "SOCKS5" {
				dst = strings.Trim(dst, "[]")
			}
			at := dst + ":" + ownPort
			if strings.Contains(dst, "::") {
				at = "[" + strings.Trim(dst, "[]") + "]:" + ownPort
			}
			if _, ok, err := ask(another, onWiFi, at); ok || err != nil {
				t.Errorf("%s: another device asked for %s: %v, %v", kind, at, ok, err)
			}
		}
		if n := reached.Load(); n != 0 {
			t.Errorf("%s: this device was reached %d times", kind, n)
		}
		if _, ok, err := ask(itself, itself, "127.0.0.1:"+ownPort); !ok || err != nil {
			t.Errorf("%s: a program of this device's asked for it: %v, %v", kind, ok, err)
		}
		reached.Store(0)
	}
}

// The proxies open, change and close while the connection goes on: at once, with what goes over one
// that changes, and nothing else. Without a connection nothing listens.
func TestProxiesChangeAtOnce(t *testing.T) {
	e := withAddresses(t)
	ctx := t.Context()
	if err := e.ApplyProxies(ctx, openSettings()); err != nil {
		t.Fatalf("without a connection: %v", err)
	}
	quiet := settingsFor()
	if err := e.Connect(ctx, profileOf("a"), quiet, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	stays, err := dialFrom(itself, itself, portOf(t, s.SOCKS5))
	if err != nil {
		t.Fatal(err)
	}
	defer stays.Close()
	if ok, err := askProxy(stays, "SOCKS5", "echo.test:80"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	within := func(what string, begun time.Time) {
		t.Helper()
		if took := time.Since(begun); took > time.Second {
			t.Errorf("%s took %v", what, took)
		}
		if !echoes(stays) {
			t.Errorf("%s ended what went over the other proxy", what)
		}
		if got := e.Status(); got.State != StateConnected || got.SOCKS5 != s.SOCKS5 {
			t.Errorf("%s: %+v", what, got)
		}
	}
	shares := quiet
	shares.HTTP = config.HTTPSettings{Listen: "0.0.0.0:0", Open: true}
	updates := e.Subscribe()
	defer updates.Cancel()
	for round := range 3 {
		begun := time.Now()
		if err := e.ApplyProxies(ctx, shares); err != nil {
			t.Fatal(err)
		}
		port := portOf(t, e.Status().HTTP)
		guest, err := dialFrom(another, onWiFi, port)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if ok, err := askProxy(guest, "HTTP", "echo.test:80"); !ok || err != nil || !echoes(guest) {
			t.Fatalf("round %d: %v, %v", round, ok, err)
		}
		within("opening one", begun)
		// Given again as it is, it goes on.
		if err := e.ApplyProxies(ctx, shares); err != nil || !echoes(guest) {
			t.Errorf("given again: %v", err)
		}
		begun = time.Now()
		if err := e.ApplyProxies(ctx, quiet); err != nil {
			t.Fatal(err)
		}
		if _, err := guest.Read(make([]byte, 1)); err == nil {
			t.Error("what another device had open goes on")
		}
		guest.Close()
		if conn, err := net.DialTimeout("tcp", netip.AddrPortFrom(onWiFi, port).String(), time.Second); err == nil {
			conn.Close()
			t.Error("it still listens")
		}
		if got := e.Status().HTTP; got != "" {
			t.Errorf("closed, and the status has it at %q", got)
		}
		within("closing it", begun)
	}
	told := false
	for done := time.After(time.Second); !told; {
		select {
		case u := <-updates.C:
			told = u.Status != nil && u.Status.HTTP != ""
		case <-done:
			t.Fatal("no one was told")
		}
	}

	// A port that is taken: it is said, the connection goes on, and once the port is free it opens.
	taken, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	shares.HTTP.Listen = taken.Addr().String()
	if strings.HasPrefix(shares.HTTP.Listen, "[::]") {
		shares.HTTP.Listen = "0.0.0.0" + strings.TrimPrefix(shares.HTTP.Listen, "[::]")
	}
	if err := e.ApplyProxies(ctx, shares); err == nil || !strings.Contains(err.Error(), "cannot listen") {
		t.Errorf("a port that is taken: %v", err)
	}
	within("a port that is taken", time.Now())
	taken.Close()
	if err := e.ApplyProxies(ctx, shares); err != nil || e.Status().HTTP == "" {
		t.Errorf("once it is free: %v, %+v", err, e.Status())
	}
	if err := e.Disconnect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := e.Status(); got.HTTP != "" || got.SOCKS5 != "" {
		t.Errorf("disconnected: %+v", got)
	}
}

// Where the system tells of no address, a proxy that is open answers on those of private networks
// alone.
func TestWhereAnOpenProxyAnswers(t *testing.T) {
	o := selfAddresses{loop: netip.Addr.IsLoopback, ask: func() []OwnAddress {
		return []OwnAddress{{Addr: netip.MustParseAddr("10.20.30.40"), Mobile: true}, {Addr: netip.MustParseAddr("192.168.43.1")}, {Addr: netip.MustParseAddr("fe80::1%rmnet0"), Mobile: true}}
	}}
	for at, want := range map[string]bool{
		"127.0.0.1": true, "::1": true, "192.168.43.1": true, "192.168.1.7": true, "172.20.10.1": true, "10.0.0.8": true, "169.254.3.4": true, "fd00::5": true, "fe80::2": true,
		"10.20.30.40": false, "fe80::1": false, "100.72.3.4": false, "203.0.113.5": false, "2001:db8::7": false, "::ffff:203.0.113.5": false,
	} {
		if got := o.answers(plain(netip.MustParseAddr(at))); got != want {
			t.Errorf("at %s: %v", at, got)
		}
	}
}

// Another app has the port of a proxy, as another VPN does that ends once this one is up: the phone
// is connected all the same, and the proxy listens as soon as the port is free. Without the tunnel
// device the proxies are all there is, and connecting fails.
func TestAProxysPortThatIsTaken(t *testing.T) {
	proxyAgain = 50 * time.Millisecond
	apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	e := running(t, testpeer.NewExits(), func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return named{apps.Device(), "test0"}, nil }
	})
	taken, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	settings := openSettings()
	settings.HTTP.Listen = taken.Addr().String()
	if err := e.Connect(t.Context(), profileOf("a"), settings, ConnectOptions{}); err == nil || !strings.Contains(err.Error(), "the HTTP proxy cannot listen") {
		t.Errorf("without a tunnel device: %v", err)
	}
	settings.TUN = config.TUNSettings{Enabled: true, DNS: []string{"tcp://198.51.100.99"}}
	if err := e.Connect(t.Context(), profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	if s.HTTP != "" || s.SOCKS5 == "" {
		t.Errorf("connected: %+v", s)
	}
	taken.Close()
	for until := time.Now().Add(5 * time.Second); e.Status().HTTP == ""; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the port is free, and the proxy does not listen")
		}
	}
	conn, err := dialFrom(itself, itself, portOf(t, e.Status().HTTP))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if ok, err := askProxy(conn, "HTTP", "echo.test:80"); !ok || err != nil || !echoes(conn) {
		t.Errorf("once it listens: %v, %v", ok, err)
	}
	// It is turned off while it waits for its port: no more is tried.
	again, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	waits := settings
	waits.HTTP.Listen = again.Addr().String()
	if err := e.ApplyProxies(t.Context(), waits); err == nil {
		t.Error("a port that is taken was taken")
	}
	waits.HTTP = config.HTTPSettings{}
	if err := e.ApplyProxies(t.Context(), waits); err != nil {
		t.Error(err)
	}
	again.Close()
	time.Sleep(300 * time.Millisecond)
	if got := e.Status(); got.HTTP != "" || got.SOCKS5 == "" || got.State != StateConnected {
		t.Errorf("turned off while it waited: %+v", got)
	}
}
