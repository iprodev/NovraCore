// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// appsBehind are applications behind the tunnel device of an engine that is
// connected with such rules, "" for none but the usual.
func appsBehind(t *testing.T, ctx context.Context, w *testpeer.Exits, rules string) *testpeer.Apps {
	t.Helper()
	apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { apps.Close() })
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return named{apps.Device(), "test0"}, nil }
	})
	e.healthInterval = time.Hour
	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, Name: "wanted0", MTU: 1400, DNS: []string{"tcp://198.51.100.99"}}
	if rules != "" {
		if err := json.Unmarshal([]byte(rules), &settings.Routing); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Reached()
	return apps
}

// An application that kept an address another VPN gave it in place of a site's,
// one that is no one's, opens the site at its first try: it is reached by the
// name the application asks it for, over TLS and without, whether any rule goes
// by names or none does.
func TestAnApplicationThatKeptAMadeUpAddress(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "the site") }))
	defer site.Close()
	pool := x509.NewCertPool()
	pool.AddCert(site.Certificate())
	for _, rules := range []string{`{"rules": [{"domain_suffix": ["blocked.test"], "action": "block"}]}`, `{"rules": []}`} {
		w := testpeer.NewExits()
		w.Forward("example.com:443", site.Listener.Addr().String())
		apps := appsBehind(t, ctx, w, rules)
		for _, addr := range []string{"198.18.0.55", "198.19.200.7", "2001:2::1c"} {
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return apps.DialContext(ctx, "tcp", net.JoinHostPort(addr, "443"))
				}}
			c := http.Client{Transport: tr, Timeout: 5 * time.Second}
			began := time.Now()
			resp, err := c.Get("https://example.com/")
			if err != nil {
				t.Errorf("%s, with the rules %s: %v", addr, rules, err)
				continue
			}
			got, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(got) != "the site" {
				t.Errorf("%s: %q", addr, got)
			}
			t.Logf("%s: the site in %v, asked of the exit: %v", addr, time.Since(began).Round(time.Millisecond), w.Reached())
		}
		// Without TLS, the name in the request.
		conn, err := apps.DialContext(ctx, "tcp", "198.18.0.55:80")
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: www.example.net\r\n\r\n")
		if _, err := io.ReadFull(conn, make([]byte, 14)); err != nil {
			t.Errorf("without TLS: %v", err)
		}
		conn.Close()
		if reached := strings.Join(w.Reached(), " "); !strings.Contains(reached, "www.example.net:80") || strings.Contains(reached, "198.18.") {
			t.Errorf("without TLS, asked of the exit: %s", reached)
		}
	}
}

// Where nothing says which site such an address is for, it is refused at once,
// so that the application asks for the name again: a connection that says none,
// one to a port where the other side speaks first, and datagrams. The rules
// still stand: a name they refuse is refused, and what they send directly by
// its address is not touched.
func TestAMadeUpAddressWithNoNameIsRefused(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	w := testpeer.NewExits()
	apps := appsBehind(t, ctx, w, `{"rules": [{"domain_suffix": ["blocked.test"], "action": "block"}]}`)
	within := func(d time.Duration, what string, try func() error) {
		t.Helper()
		began := time.Now()
		if err := try(); err == nil {
			t.Errorf("%s: answered", what)
		} else if took := time.Since(began); took > d {
			t.Errorf("%s: refused only after %v: %v", what, took.Round(time.Millisecond), err)
		} else {
			t.Logf("%s: refused after %v: %v", what, took.Round(time.Millisecond), err)
		}
	}
	says := func(network, addr, what string) func() error {
		return func() error {
			conn, err := apps.DialContext(ctx, network, addr)
			if err != nil {
				return err
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.WriteString(conn, what); err != nil {
				return err
			}
			_, err = conn.Read(make([]byte, 100))
			return err
		}
	}
	within(time.Second, "a connection that says no name", says("tcp", "198.18.0.55:443", "\x01\x02\x03\x04"))
	within(time.Second, "where the other side speaks first", says("tcp", "198.18.0.55:22", ""))
	within(time.Second, "over IPv6", says("tcp", "[2001:2::1c]:443", "\x01\x02\x03\x04"))
	// Told by ICMP (netstack's own test), which these applications do not hear.
	if err := says("udp", "198.18.0.55:443", "a QUIC packet")(); err == nil {
		t.Error("a datagram was answered")
	}
	within(time.Second, "a name the rules refuse", says("tcp", "198.18.0.55:80", "GET / HTTP/1.1\r\nHost: www.blocked.test\r\n\r\n"))
	if got := w.Reached(); len(got) > 0 {
		t.Errorf("asked of the exit: %v", got)
	}
}

// Which addresses are no one's; and that one is reached by the name it is asked
// for as the rules say of the name, or, where they send it directly by its
// address, as it is.
func TestMadeUpAddresses(t *testing.T) {
	for addr, want := range map[string]bool{
		"198.18.0.1:443": true, "198.19.255.254:80": true, "[2001:2::1]:443": true, "[::ffff:198.18.3.4]:443": true,
		"198.18.110.2:853": false, "198.18.110.1:443": false, "10.10.34.36:443": false, "198.18.0.1.example.com:443": false,
	} {
		if got := madeUp(mustAddress(t, addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
	for _, p := range benchmarks {
		if before := transport.AddressFromAddrPort(netip.AddrPortFrom(p.Addr().Prev(), 443)); madeUp(before) {
			t.Errorf("%s, before %s, is taken for one of it", before, p)
		}
	}
	for name, want := range map[string]string{"WWW.Example.com.": "www.example.com:443", "": "", "localhost": "", "198.18.0.9": ""} {
		q, ok := byName(router.Query{Network: "tcp", Dst: mustAddress(t, "198.18.0.1:443"), Name: name, Protocol: "tls"})
		if ok != (want != "") || ok && (q.Dst.String() != want || q.Name != "" || q.Protocol != "tls") {
			t.Errorf("%q: %+v %v", name, q, ok)
		}
	}
	rules, err := router.New(router.Config{Rules: []router.Rule{{IP: []string{"198.18.5.0/24"}, Action: router.Direct}}, Default: router.Direct})
	if err != nil {
		t.Fatal(err)
	}
	r := &routed{router: rules, log: slog.New(slog.DiscardHandler), c: &routeCounters{}}
	for addr, want := range map[string]bool{"198.18.5.9:5000": false, "198.18.6.9:5000": true} {
		if got := r.falsePacket(mustAddress(t, addr)); got != want {
			t.Errorf("datagrams to %s refused: %v", addr, got)
		}
		if got := r.sendsDirectly(context.Background(), router.Query{Network: "tcp", Dst: mustAddress(t, addr)}); got == want {
			t.Errorf("%s sent directly by a rule: %v", addr, got)
		}
	}
}
