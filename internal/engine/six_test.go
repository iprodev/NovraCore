// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// serveZone has a resolver answer for names over UDP and TCP, at the address it returns.
func serveZone(t *testing.T, names map[string][]netip.Addr) string {
	t.Helper()
	z := &zone{names: names}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conn, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if response, _, err := z.Exchange(context.Background(), buf[:n]); err == nil {
				conn.WriteTo(response, from)
			}
		}
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				for {
					var size [2]byte
					if _, err := io.ReadFull(c, size[:]); err != nil {
						return
					}
					query := make([]byte, binary.BigEndian.Uint16(size[:]))
					if _, err := io.ReadFull(c, query); err != nil {
						return
					}
					response, _, err := z.Exchange(context.Background(), query)
					if err != nil {
						return
					}
					c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(response))), response...))
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// onIPv6 has the network the device is on have IPv6, or none, as it is told.
func onIPv6(t *testing.T) *atomic.Bool {
	has, was := &atomic.Bool{}, hasIPv6
	hasIPv6 = func(context.Context) bool { return has.Load() }
	t.Cleanup(func() { hasIPv6 = was })
	return has
}

// insideAndOutside are applications behind the device of an engine whose rules send directly the
// names under inside.test, and some addresses. The network's own resolver knows the names inside,
// and the tunnel's those outside.
func insideAndOutside(t *testing.T, ctx context.Context, w *testpeer.Exits, inside, outside map[string][]netip.Addr) *testpeer.Apps {
	t.Helper()
	apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apps.Close() })
	network := serveZone(t, inside)
	w.Forward("198.51.100.99:53", serveZone(t, outside))
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return named{apps.Device(), "test0"}, nil }
		cfg.Resolvers = func() []string { return []string{network} }
	})
	e.healthInterval = time.Hour
	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, Name: "wanted0", MTU: 1400, DNS: []string{"tcp://198.51.100.99"}}
	if err := json.Unmarshal([]byte(`{"rules": [{"domain_suffix": ["inside.test"], "action": "direct"}, {"ip": ["2001:db8:8::/48"], "action": "direct"}]}`), &settings.Routing); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	return apps
}

func addrsFrom(texts ...string) (addrs []netip.Addr) {
	for _, text := range texts {
		addrs = append(addrs, netip.MustParseAddr(text))
	}
	return addrs
}

// given is what the device's resolver gives an application for a name.
func given(t *testing.T, ctx context.Context, apps *testpeer.Apps, name string, typ dnsmessage.Type) []netip.Addr {
	t.Helper()
	conn, err := apps.DialContext(ctx, "udp", "192.168.1.1:53")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	msg := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name + "."), Type: typ, Class: dnsmessage.ClassINET}}}
	query, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 4096)
	if _, err := conn.Write(query); err != nil {
		t.Fatal(err)
	}
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if code := buf[3] & 0x0f; code != 0 {
		t.Errorf("%s: answered with code %d", name, code)
	}
	addrs, _, err := addrsOf(buf[:n], typ)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return addrs
}

// pageOf is the page of a site that an application asks for by its name at an address of its own.
func pageOf(ctx context.Context, apps *testpeer.Apps, name string, at netip.AddrPort) (string, error) {
	client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // for the name alone
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return apps.DialContext(ctx, "tcp", at.String())
		}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name+"/", nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	return string(got), err
}

// On a network without IPv6 a site that goes directly has no IPv6 address, whether the rules know
// it by its name or by that address: an application that tried it first found its connection taken,
// and closed. What goes through the tunnel has its, as the server may have IPv6; so has what is on
// the local network. Where the device goes to a network with IPv6, and back, it is so at once.
func TestASiteThatGoesDirectlyHasNoIPv6AddressWithoutIPv6(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	has := onIPv6(t)
	apps := insideAndOutside(t, ctx, testpeer.NewExits(), map[string][]netip.Addr{
		"site.inside.test.": addrsFrom("198.51.100.7", "2001:db8:7::7"),
		"nas.inside.test.":  addrsFrom("192.168.1.9", "fd12:3456::9"),
	}, map[string][]netip.Addr{
		"listed.test.": addrsFrom("198.51.100.8", "2001:db8:8::8"),
		"far.test.":    addrsFrom("198.51.100.9", "2001:db8:9::9"),
	})
	for i, six := range []bool{false, true, false} {
		has.Store(six)
		if i > 0 {
			time.Sleep(networkEvery + 100*time.Millisecond)
		}
		for name, c := range map[string]struct {
			four, six string
			always    bool // it has its IPv6 address whatever the network
		}{
			"site.inside.test": {"198.51.100.7", "2001:db8:7::7", false},
			"listed.test":      {"198.51.100.8", "2001:db8:8::8", false},
			"far.test":         {"198.51.100.9", "2001:db8:9::9", true},
			"nas.inside.test":  {"192.168.1.9", "fd12:3456::9", true},
		} {
			if got := given(t, ctx, apps, name, dnsmessage.TypeA); !slices.Equal(got, addrsFrom(c.four)) {
				t.Errorf("IPv6 %v: %s has the IPv4 addresses %v, want %s", six, name, got, c.four)
			}
			var want []netip.Addr
			if six || c.always {
				want = addrsFrom(c.six)
			}
			if got := given(t, ctx, apps, name, dnsmessage.TypeAAAA); !slices.Equal(got, want) {
				t.Errorf("IPv6 %v: %s has the IPv6 addresses %v, want %v", six, name, got, want)
			}
		}
	}
}

// An application may have the IPv6 address of such a site all the same: from a resolver of its own,
// or from the network the device was on before. The site is reached over IPv4 then, by the name it is
// asked for: directly, or as the rules say of its IPv4 address.
func TestAnIPv6AddressOnANetworkWithoutIPv6(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	onIPv6(t)
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "the site") }))
	defer site.Close()
	at := netip.MustParseAddrPort(site.Listener.Addr().String())
	w := testpeer.NewExits()
	w.Forward(at.String(), at.String())
	apps := insideAndOutside(t, ctx, w, map[string][]netip.Addr{
		// The first of its addresses takes no connections.
		"site.inside.test.": append(addrsFrom("127.0.0.9", "2001:db8:7::7"), at.Addr()),
	}, map[string][]netip.Addr{
		"listed.test.": append(addrsFrom("2001:db8:8::8"), at.Addr()),
	})
	for _, c := range []struct {
		name, six string
		tunnel    bool // its IPv4 address goes through the tunnel
	}{{"site.inside.test", "2001:db8:7::7", false}, {"listed.test", "2001:db8:8::8", true}} {
		w.Reached()
		began := time.Now()
		got, err := pageOf(ctx, apps, c.name, netip.AddrPortFrom(netip.MustParseAddr(c.six), at.Port()))
		if err != nil {
			t.Errorf("%s at %s: %v", c.name, c.six, err)
			continue
		}
		reached := strings.Join(w.Reached(), " ")
		t.Logf("%s at %s: %q in %v; asked of the exit: %s", c.name, c.six, got, time.Since(began).Round(time.Millisecond), reached)
		if got != "the site" {
			t.Errorf("%s at %s: %q", c.name, c.six, got)
		}
		if strings.Contains(reached, at.String()) != c.tunnel || strings.Contains(reached, "2001:db8:") {
			t.Errorf("%s at %s: asked of the exit: %s", c.name, c.six, reached)
		}
	}
}

// One of a site's addresses may be silent. It takes its share of the time there is for the site, and
// the next is tried in what is left.
func TestASilentAddressLeavesTimeForTheNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var to []router.Query
	for _, at := range []string{"198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443"} {
		to = append(to, router.Query{Network: "tcp", Dst: transport.AddressFromAddrPort(netip.MustParseAddrPort(at)), Name: "site.test"})
	}
	conn, _ := net.Pipe()
	var tried []string
	got, err := dialFirst(ctx, to, func(ctx context.Context, q router.Query) (net.Conn, error) {
		if tried = append(tried, q.Dst.String()); len(tried) == 2 {
			return conn, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil || got != conn || len(tried) != 2 {
		t.Errorf("%v after %v, %v", got, tried, err)
	}
	// The last one's fault is what the application's dial gets.
	refused := errors.New("refused")
	if _, err := dialFirst(ctx, to, func(context.Context, router.Query) (net.Conn, error) { return nil, refused }); !errors.Is(err, refused) {
		t.Errorf("where none is reached: %v", err)
	}
}

// The server may have no IPv6, or some that leads nowhere. An application that tries a site's IPv6
// address first found its connection taken, and closed, or silent for twenty seconds. The site is
// reached over IPv4 then, by the name it is asked for, and has no IPv6 address as soon as the server is
// known to have none.
func TestASiteThroughATunnelWithoutIPv6(t *testing.T) {
	for name, c := range map[string]struct {
		has    func(*testpeer.Exits)
		within time.Duration // the first page comes
	}{
		"none":              {func(w *testpeer.Exits) { w.IPv6(testpeer.WithoutIPv6) }, time.Second},
		"some that is dead": {func(w *testpeer.Exits) { w.IPv6(testpeer.WithSilentIPv6) }, sixWait + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			onIPv6(t)
			site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "the site") }))
			defer site.Close()
			at := netip.MustParseAddrPort(site.Listener.Addr().String())
			six := netip.MustParseAddr("2001:db8:9::9")
			w := testpeer.NewExits()
			c.has(w)
			w.Forward(at.String(), at.String())
			apps := insideAndOutside(t, ctx, w, nil, map[string][]netip.Addr{"far.test.": {six, at.Addr()}})
			if got := given(t, ctx, apps, "far.test", dnsmessage.TypeAAAA); !slices.Equal(got, []netip.Addr{six}) {
				t.Errorf("before anything was asked of the server the site has the IPv6 addresses %v", got)
			}
			began := time.Now()
			got, err := pageOf(ctx, apps, "far.test", netip.AddrPortFrom(six, at.Port()))
			if took := time.Since(began); got != "the site" || err != nil || took > c.within {
				t.Errorf("the first page: %q, %v, after %v", got, err, took)
			}
			for began = time.Now(); len(given(t, ctx, apps, "far.test", dnsmessage.TypeAAAA)) > 0; time.Sleep(50 * time.Millisecond) {
				if time.Since(began) > sixLook+time.Second {
					t.Fatal("the site still has its IPv6 address")
				}
			}
			if got := given(t, ctx, apps, "far.test", dnsmessage.TypeA); !slices.Equal(got, []netip.Addr{at.Addr()}) {
				t.Errorf("the site has the IPv4 addresses %v", got)
			}
			// One that kept the address, and one whose name cannot be told.
			w.Reached()
			began = time.Now()
			got, err = pageOf(ctx, apps, "far.test", netip.AddrPortFrom(six, at.Port()))
			if took := time.Since(began); got != "the site" || err != nil || took > time.Second {
				t.Errorf("a page at an address that was kept: %q, %v, after %v", got, err, took)
			}
			conn, err := apps.DialContext(ctx, "tcp", netip.AddrPortFrom(six, 5222).String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			began = time.Now()
			conn.SetDeadline(began.Add(10 * time.Second))
			conn.Write([]byte("neither TLS nor HTTP"))
			if n, err := conn.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || time.Since(began) > time.Second {
				t.Errorf("without a name: %d bytes, %v, after %v", n, err, time.Since(began))
			}
			if reached := strings.Join(w.Reached(), " "); strings.Contains(reached, "2001:db8:") {
				t.Errorf("asked of the server after it was known: %s", reached)
			}
		})
	}
}

// A single IPv6 address may be silent where the server has IPv6. That site alone is reached over IPv4,
// and all keep their IPv6 addresses.
func TestASilentIPv6Address(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	onIPv6(t)
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "the site") }))
	defer site.Close()
	at := netip.MustParseAddrPort(site.Listener.Addr().String())
	silent, other := netip.MustParseAddr("2001:db8:9::9"), netip.MustParseAddr("2001:db8:a::a")
	w := testpeer.NewExits()
	w.Forward(at.String(), at.String())
	w.Ignore(netip.AddrPortFrom(silent, at.Port()).String())
	w.Forward(netip.AddrPortFrom(other, at.Port()).String(), at.String())
	apps := insideAndOutside(t, ctx, w, nil, map[string][]netip.Addr{"far.test.": {silent, at.Addr()}, "other.test.": {other}})
	began := time.Now()
	got, err := pageOf(ctx, apps, "far.test", netip.AddrPortFrom(silent, at.Port()))
	if took := time.Since(began); got != "the site" || err != nil || took < sixWait || took > sixWait+time.Second {
		t.Errorf("the page of the silent one: %q, %v, after %v", got, err, took)
	}
	time.Sleep(time.Second) // it was looked for the server's IPv6 meanwhile
	for name, six := range map[string]netip.Addr{"far.test": silent, "other.test": other} {
		if got := given(t, ctx, apps, name, dnsmessage.TypeAAAA); !slices.Equal(got, []netip.Addr{six}) {
			t.Errorf("%s has the IPv6 addresses %v, want %v", name, got, six)
		}
	}
	w.Reached()
	if got, err := pageOf(ctx, apps, "other.test", netip.AddrPortFrom(other, at.Port())); got != "the site" || err != nil {
		t.Errorf("the page of the other: %q, %v", got, err)
	}
	if reached := w.Reached(); !slices.Contains(reached, netip.AddrPortFrom(other, at.Port()).String()) {
		t.Errorf("asked of the server for the other's page: %v", reached)
	}
}

// What is known of a server's IPv6 is not taken for the next one's.
func TestAnotherServersIPv6(t *testing.T) {
	o := newOutbound()
	if o.six.missing() {
		t.Error("missing before anything is known")
	}
	o.six.found(true)
	if !o.six.missing() {
		t.Error("not missing where it was not found")
	}
	o.reset()
	if o.six.missing() {
		t.Error("missing at the next server")
	}
}

// Of two connections begun one beside the other the first to be made is taken, and the other let go.
func TestDialBeside(t *testing.T) {
	closed := make(chan string, 4)
	after := func(name string, d time.Duration, err error) func(context.Context) (net.Conn, error) {
		return func(ctx context.Context) (net.Conn, error) {
			time.Sleep(d) // it does not look at ctx: it may be there though it was let go
			if err != nil {
				return nil, err
			}
			near, _ := net.Pipe()
			return closing{near, func() { closed <- name }}, nil
		}
	}
	const wait = 100 * time.Millisecond
	failed, other := errors.New("the first's fault"), errors.New("the second's")
	for name, c := range map[string]struct {
		first, second func(context.Context) (net.Conn, error)
		took          time.Duration
		err           error
		closes        string
	}{
		"the first is there in time":   {after("first", wait/2, nil), after("second", 0, nil), wait / 2, nil, ""},
		"the first is late":            {after("first", 3*wait, nil), after("second", 0, nil), wait, nil, "first"},
		"the second is later":          {after("first", 2*wait, nil), after("second", 3*wait, nil), 2 * wait, nil, "second"},
		"the first fails at once":      {after("first", 0, failed), after("second", wait/2, nil), wait / 2, nil, ""},
		"both fail, the second sooner": {after("first", 2*wait, failed), after("second", 0, other), 2 * wait, failed, ""},
	} {
		t.Run(name, func(t *testing.T) {
			began := time.Now()
			conn, err := dialBeside(context.Background(), wait, c.first, c.second)
			if took := time.Since(began); !errors.Is(err, c.err) || (conn == nil) != (c.err != nil) || took < c.took || took > c.took+wait {
				t.Errorf("%v, %v after %v, want %v after %v", conn, err, took, c.err, c.took)
			}
			if c.closes != "" {
				select {
				case got := <-closed:
					if got != c.closes {
						t.Errorf("the %s was closed", got)
					}
				case <-time.After(5 * time.Second):
					t.Errorf("the %s was not closed", c.closes)
				}
			}
			select {
			case got := <-closed:
				t.Errorf("the %s was closed", got)
			case <-time.After(wait / 2):
			}
		})
	}
}

// closing is a connection that says when it is closed.
type closing struct {
	net.Conn
	told func()
}

func (c closing) Close() error {
	c.told()
	return c.Conn.Close()
}
