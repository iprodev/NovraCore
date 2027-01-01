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
	ask := func(name string, typ dnsmessage.Type) []netip.Addr {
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
			if got := ask(name, dnsmessage.TypeA); !slices.Equal(got, addrsFrom(c.four)) {
				t.Errorf("IPv6 %v: %s has the IPv4 addresses %v, want %s", six, name, got, c.four)
			}
			var want []netip.Addr
			if six || c.always {
				want = addrsFrom(c.six)
			}
			if got := ask(name, dnsmessage.TypeAAAA); !slices.Equal(got, want) {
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
		client := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // for the name alone
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return apps.DialContext(ctx, "tcp", netip.AddrPortFrom(netip.MustParseAddr(c.six), at.Port()).String())
			}}}
		resp, err := client.Get("https://" + c.name + "/")
		if err != nil {
			t.Errorf("%s at %s: %v", c.name, c.six, err)
			continue
		}
		got, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		reached := strings.Join(w.Reached(), " ")
		t.Logf("%s at %s: %q in %v; asked of the exit: %s", c.name, c.six, got, time.Since(began).Round(time.Millisecond), reached)
		if string(got) != "the site" {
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
