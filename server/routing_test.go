// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

func TestRoutingIsChecked(t *testing.T) {
	socks := Outbound{Tag: "warp", Type: OutboundSOCKS5, Servers: []string{"127.0.0.1:1080"}}
	for _, tc := range []struct {
		name string
		r    Routing
		bad  string
	}{
		{"fine", Routing{Outbounds: []Outbound{socks}, Rules: []router.Rule{{DomainSuffix: []string{"openai.com"}, Outbound: "warp"}, {IP: []string{"geoip:private"}, Outbound: "block"}}, Default: "direct"}, ""},
		{"a default proxy", Routing{Outbounds: []Outbound{socks}, Default: "warp"}, ""},
		{"no outbound", Routing{Rules: []router.Rule{{DomainSuffix: []string{"x.com"}}}}, "outbound"},
		{"unknown outbound", Routing{Rules: []router.Rule{{DomainSuffix: []string{"x.com"}, Outbound: "nowhere"}}}, "no outbound"},
		{"unknown default", Routing{Default: "nowhere"}, "default"},
		{"a taken tag", Routing{Outbounds: []Outbound{{Tag: "direct", Type: OutboundSOCKS5, Servers: []string{"a:1"}}}}, "taken"},
		{"a bad tag", Routing{Outbounds: []Outbound{{Tag: "Big Tag", Type: OutboundSOCKS5, Servers: []string{"a:1"}}}}, "tag"},
		{"a bad type", Routing{Outbounds: []Outbound{{Tag: "x", Type: "vmess", Servers: []string{"a:1"}}}}, "type"},
		{"no servers", Routing{Outbounds: []Outbound{{Tag: "x", Type: OutboundHTTP}}}, "servers"},
		{"a bad server", Routing{Outbounds: []Outbound{{Tag: "x", Type: OutboundHTTP, Servers: []string{"nowhere"}}}}, "host:port"},
		{"a bad rule", Routing{Rules: []router.Rule{{Port: []string{"lots"}, Outbound: "block"}}}, "routing"},
		{"a bad strategy", Routing{DomainStrategy: "sometimes"}, "domain_strategy"},
	} {
		err := tc.r.Validate()
		if (tc.bad == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.bad)) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	f := &File{Exit: Exit{Mode: ModePipe, Upstream: "127.0.0.1:9"}, Routing: &Routing{Default: "block"},
		Inbounds: []Inbound{{Type: InboundTLS, Address: "1.2.3.4"}}}
	if err := f.Validate(); err == nil || !strings.Contains(err.Error(), "pipe") {
		t.Errorf("routing in pipe mode: %v", err)
	}
}

// countingStreams reaches every destination at 127.0.0.1, by its port, and
// counts what it is asked for: it stands for a proxy far away.
type countingStreams struct{ asked atomic.Int64 }

func (d *countingStreams) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	d.asked.Add(1)
	return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", dst.Port()))
}

type countingPackets struct {
	asked atomic.Int64
	ports sync.Map // of its own sockets
}

func (d *countingPackets) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	d.asked.Add(1)
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(dst.Port())})
	if err != nil {
		return nil, err
	}
	d.ports.Store(conn.LocalAddr().(*net.UDPAddr).Port, true)
	return connectedUDP{conn}, nil
}

// has reports whether port is of a socket of its own.
func (d *countingPackets) has(port int) bool {
	_, ok := d.ports.Load(port)
	return ok
}

type connectedUDP struct{ *net.UDPConn }

func (c connectedUDP) WriteTo(b []byte, _ net.Addr) (int, error) { return c.UDPConn.Write(b) }

// httpProxy is an HTTP CONNECT proxy that asks for a name and password and
// reaches every destination at 127.0.0.1.
func httpProxy(t *testing.T, asked *atomic.Int64) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "connect only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != "Basic aGVtbjpzM2NyZXQ=" { // hemn:s3cret
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		asked.Add(1)
		_, port, _ := net.SplitHostPort(r.Host)
		up, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			up.Close()
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n")
		go func() { io.Copy(up, rw); up.Close() }()
		io.Copy(conn, up)
		conn.Close()
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

// Routing on the server, as Xray's: destinations a rule names go through a
// SOCKS5 proxy (one of two servers, the other dead) or an HTTP one, or
// nowhere; the rest directly. A destination given by address is routed by
// the name its TLS asks for. UDP goes through the SOCKS5 proxy too. The
// API changes the routing while the server runs.
func TestRouting(t *testing.T) {
	streams, packets := &countingStreams{}, &countingPackets{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		(&socks5.Server{Dialer: streams, PacketDialer: packets, Username: "hemn", Password: "s3cret"}).Serve(ctx, ln)
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	var viaHTTP atomic.Int64
	httpAddr := httpProxy(t, &viaHTTP)
	dead := fmt.Sprintf("127.0.0.1:%d", freePort(t, false))

	routing := &Routing{
		Outbounds: []Outbound{
			{Tag: "lightwarp", Type: OutboundSOCKS5, Servers: []string{dead, ln.Addr().String()}, Username: "hemn", Password: "s3cret"},
			{Tag: "office", Type: OutboundHTTP, Servers: []string{httpAddr}, Username: "hemn", Password: "s3cret"},
		},
		Rules: []router.Rule{
			{DomainSuffix: []string{"pool.test"}, Outbound: "lightwarp"},
			{DomainSuffix: []string{"office.test"}, Outbound: "office"},
			{Domain: []string{"full:nowhere.test"}, Outbound: OutboundBlock},
			{Network: "udp", Outbound: "lightwarp"},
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

	dest, body := payloadServer(t, 64<<10)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(dest.URL, "http://"))
	want := func(url string, ok bool) {
		t.Helper()
		got, err := fetch(t, ch, url)
		if ok && (err != nil || string(got) != string(body)) {
			t.Errorf("%s: %d bytes, %v", url, len(got), err)
		}
		if !ok && err == nil {
			t.Errorf("%s: reached", url)
		}
	}

	want(dest.URL, true) // directly
	if streams.asked.Load() != 0 || viaHTTP.Load() != 0 {
		t.Errorf("a direct destination went through a proxy")
	}
	for i := range 3 {
		want(fmt.Sprintf("http://www.pool.test:%s/", port), true)
		if n := streams.asked.Load(); n != int64(i+1) {
			t.Errorf("through the SOCKS5 proxy: %d asked, want %d", n, i+1)
		}
	}
	want(fmt.Sprintf("http://office.test:%s/", port), true)
	if viaHTTP.Load() != 1 {
		t.Errorf("through the HTTP proxy: %d", viaHTTP.Load())
	}
	want(fmt.Sprintf("http://nowhere.test:%s/", port), false)

	// A destination given by address goes where the name its TLS asks
	// for says.
	tlsDest := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "over tls") }))
	defer tlsDest.Close()
	d, _ := ch.Dialer()
	before := streams.asked.Load()
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			a, _ := transport.ParseAddress(addr)
			return d.DialStream(ctx, a)
		},
		TLSClientConfig: &tls.Config{ServerName: "api.pool.test", InsecureSkipVerify: true},
	}}
	resp, err := client.Get(tlsDest.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "over tls" || streams.asked.Load() != before+1 {
		t.Errorf("by the name in its TLS: %q, %d asked", b, streams.asked.Load()-before)
	}

	// UDP goes through the SOCKS5 proxy's relay.
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(append([]byte("echo:"), buf[:n]...), from)
		}
	}()
	pd, ok := ch.PacketDialer()
	if !ok {
		t.Fatal("the chain carries no datagrams")
	}
	dst, _ := transport.ParseAddress(echo.LocalAddr().String())
	pctx, pcancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer pcancel()
	pc, err := pd.DialPacket(pctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	got := ""
	buf := make([]byte, 64)
	for range 10 { // datagrams may be lost
		pc.WriteTo([]byte("hi"), nil)
		pc.SetReadDeadline(time.Now().Add(time.Second))
		if n, _, err := pc.ReadFrom(buf); err == nil {
			got = string(buf[:n])
			break
		}
	}
	if got != "echo:hi" || packets.asked.Load() == 0 {
		t.Errorf("UDP through the proxy: %q, %d flows", got, packets.asked.Load())
	}

	// The API shows the routing, and changes it while the server runs.
	var shown Routing
	if _, err := ts.call("GET", "/api/routing", nil, &shown); err != nil || len(shown.Rules) != 1+4 || len(shown.Outbounds) != 2 { // the rule for BitTorrent before them
		t.Fatalf("the routing shown: %+v, %v", shown, err)
	}
	if code, err := ts.call("PUT", "/api/routing", Routing{Default: "nowhere"}, nil); code != http.StatusBadRequest {
		t.Errorf("a bad routing: %d, %v", code, err)
	}
	before = streams.asked.Load()
	if _, err := ts.call("PUT", "/api/routing", Routing{Outbounds: routing.Outbounds[:1], Default: "lightwarp"}, nil); err != nil {
		t.Fatal(err)
	}
	want(dest.URL, true)
	if streams.asked.Load() != before+1 {
		t.Errorf("a default proxy was not used")
	}
	if _, err := ts.call("PUT", "/api/routing", Routing{Default: OutboundBlock}, nil); err != nil {
		t.Fatal(err)
	}
	want(dest.URL, false)
	if _, err := ts.call("PUT", "/api/routing", Routing{}, nil); err != nil {
		t.Fatal(err)
	}
	if ts.File().Routing != nil {
		t.Errorf("an empty routing is kept: %+v", ts.File().Routing)
	}
	want(fmt.Sprintf("http://127.0.0.1:%s/", port), true)
	if f, err := ReadFile(ts.path); err != nil || f.Routing != nil {
		t.Errorf("the file: %v, %+v", err, f)
	}
}
