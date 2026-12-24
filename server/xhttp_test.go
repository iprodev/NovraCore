// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
)

// XHTTP: to the server itself over HTTP/2 (both ways of sending up, every
// ClientHello form), and through a CDN that speaks HTTP/2 or HTTP/1.1 to
// clients and plain HTTP/1.1 to the server; strangers get the page.
func TestXHTTP(t *testing.T) {
	direct, behind := freePort(t, false), freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", direct), Address: "127.0.0.1", Name: "x.novra.test", Path: "/a-secret"},
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", behind), Host: "cdn.novra.test", Path: "/another-secret", Forms: []string{"pieces"}},
		)
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var ways []string
	for _, c := range p.Chains {
		ways = append(ways, c.Stages())
	}
	want := "relay > tls:whole > direct, relay > tls:pieces > direct, relay > tls:sni > direct, relay > noise-kcp > dns > dns, " +
		"relay > xhttp:whole > direct, relay > xhttp:pieces > direct, relay > xhttp:sni > direct, relay > xhttp:pieces > direct"
	if got := strings.Join(ways, ", "); got != want {
		t.Fatalf("the ways of the link: %s", got)
	}
	// The link's address carries the port the server listens on.
	xhttp := p.Chains[4]
	withOptions(t, xhttp, func(o map[string]any) {
		if o["server"] != fmt.Sprintf("127.0.0.1:%d", direct) || o["name"] != "x.novra.test" || o["pins"] == nil || o["path"] != "/a-secret" {
			t.Errorf("the direct chain: %v", o)
		}
	})

	// The CDN: TLS for the host, the requests passed on to the server
	// over plain HTTP/1.1, the long answer as it comes.
	caPEM, edgeCert := testCA(t, "cdn.novra.test")
	origin, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", behind))
	edge := func(h2 bool) *httptest.Server {
		e := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(origin))
		e.EnableHTTP2 = h2
		e.TLS = &tls.Config{Certificates: []tls.Certificate{edgeCert}}
		e.StartTLS()
		t.Cleanup(e.Close)
		return e
	}
	h2edge, h1edge := edge(true), edge(false)
	throughEdge := func(e *httptest.Server) config.Chain {
		return withOptions(t, p.Chains[7], func(o map[string]any) {
			if o["host"] != "cdn.novra.test" || o["server"] != "cdn.novra.test:443" || o["path"] != "/another-secret" {
				t.Errorf("the CDN's chain: %v", o)
			}
			o["server"] = strings.TrimPrefix(e.URL, "https://")
			o["ca"] = string(caPEM)
		})
	}

	dest, body := payloadServer(t, 1<<20)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	}))
	t.Cleanup(sink.Close)
	chains := map[string]config.Chain{
		"direct, stream-up":          xhttp,
		"direct, packet-up":          withOptions(t, xhttp, func(o map[string]any) { o["mode"] = "packet-up" }),
		"direct, in tiny pieces":     p.Chains[6],
		"CDN over HTTP/2":            throughEdge(h2edge),
		"CDN over HTTP/1.1":          throughEdge(h1edge),
		"CDN over HTTP/2, stream-up": withOptions(t, throughEdge(h2edge), func(o map[string]any) { o["mode"] = "stream-up" }),
	}
	for name, c := range chains {
		t.Run(name, func(t *testing.T) {
			ch, err := build(t, c, 20*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer ch.Close()
			for range 2 {
				got, err := fetch(t, ch, dest.URL)
				if err != nil || !bytes.Equal(got, body) {
					t.Fatalf("fetched %d bytes, %v", len(got), err)
				}
			}
			// Up as well as down.
			if err := upload(t, ch, sink.URL, 3<<20); err != nil {
				t.Fatalf("upload: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if a, err := ch.Stages()[0].(accounter).Account(ctx); err != nil || a.Name != "alice" {
				t.Errorf("alice's account: %+v, %v", a, err)
			}
		})
	}

	// Strangers get the page, and nothing on the secret path.
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	for _, u := range []string{
		fmt.Sprintf("https://127.0.0.1:%d/", direct),
		fmt.Sprintf("https://127.0.0.1:%d/a-secret/nothing", direct),
		fmt.Sprintf("http://127.0.0.1:%d/", behind),
	} {
		resp, err := client.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.HasSuffix(u, "/") && (resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "<html")) {
			t.Errorf("%s: %d %q", u, resp.StatusCode, page)
		}
		if strings.HasSuffix(u, "nothing") && resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", u, resp.StatusCode)
		}
	}
}

// upload posts n bytes through a chain to url, which answers how many it
// read.
func upload(t *testing.T, ch *chain.Chain, url string, n int) error {
	t.Helper()
	resp, err := clientOver(t, ch).Post(url, "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("u"), n)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	got, _ := io.ReadAll(resp.Body)
	if string(got) != fmt.Sprint(n) {
		return fmt.Errorf("the server read %s bytes of %d", got, n)
	}
	return nil
}

// XHTTP over plain HTTP/1.1: the requests and their answers are seen, and
// nothing else: not TLS, not who the user is, not where they go. The
// server is known by its key alone; what is for TLS is not taken.
func TestXHTTPPlain(t *testing.T) {
	port := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: "127.0.0.1", Path: "/plain-secret", Plain: true})
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var plain *config.Chain
	for i, c := range p.Chains {
		if c.Stages() == "relay > xhttp:plain > direct" {
			plain = &p.Chains[i]
		}
		if strings.Contains(c.Stages(), "xhttp") && c.Stages() != "relay > xhttp:plain > direct" {
			t.Errorf("a plain way in another form: %s", c.Stages())
		}
	}
	if plain == nil {
		t.Fatal("no plain way in the link")
	}
	withOptions(t, *plain, func(o map[string]any) {
		if o["plain"] != true || o["server"] != fmt.Sprintf("127.0.0.1:%d", port) || o["path"] != "/plain-secret" ||
			o["name"] != nil || o["pins"] != nil || o["fragment"] != nil || o["server_key"] == nil {
			t.Errorf("the plain chain: %v", o)
		}
	})

	// What a filter on the way sees.
	var mu sync.Mutex
	var up, down bytes.Buffer
	tap, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tap.Close() })
	go func() {
		for {
			c, err := tap.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				c.Close()
				continue
			}
			copyTo := func(dst, src net.Conn, seen *bytes.Buffer) {
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if n > 0 {
						mu.Lock()
						if seen.Len() < 8<<20 {
							seen.Write(buf[:n])
						}
						mu.Unlock()
						dst.Write(buf[:n])
					}
					if err != nil {
						dst.Close()
						return
					}
				}
			}
			go copyTo(s, c, &up)
			go copyTo(c, s, &down)
		}
	}()
	viaTap := withOptions(t, *plain, func(o map[string]any) { o["server"] = tap.Addr().String() })

	dest, body := payloadServer(t, 1<<20)
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprint(w, n)
	}))
	t.Cleanup(sink.Close)
	ch, err := build(t, viaTap, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	for range 2 {
		got, err := fetch(t, ch, dest.URL)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("fetched %d bytes, %v", len(got), err)
		}
	}
	if err := upload(t, ch, sink.URL, 3<<20); err != nil {
		t.Fatalf("upload: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if a, err := ch.Stages()[0].(accounter).Account(ctx); err != nil || a.Name != "alice" {
		t.Errorf("alice's account: %+v, %v", a, err)
	}

	mu.Lock()
	sent, got := up.Bytes(), down.Bytes()
	mu.Unlock()
	if !bytes.HasPrefix(sent, []byte("GET /plain-secret/")) || !bytes.Contains(sent, []byte(" HTTP/1.1\r\nHost: 127.0.0.1:")) || !bytes.Contains(sent, []byte("POST /plain-secret/")) {
		t.Errorf("what went up does not begin as web requests: %q", sent[:min(len(sent), 200)])
	}
	if !bytes.HasPrefix(got, []byte("HTTP/1.1 200 OK\r\n")) {
		t.Errorf("what came down does not begin as an answer: %q", got[:min(len(got), 200)])
	}
	for _, secret := range []string{"alice", strings.TrimPrefix(dest.URL, "http://"), strings.TrimPrefix(sink.URL, "http://"), "uuuuuuuuuuuuuuuu"} {
		if bytes.Contains(sent, []byte(secret)) || bytes.Contains(got, []byte(secret)) {
			t.Errorf("%q is seen on the way", secret)
		}
	}
	if bytes.Contains(got, body[:64]) {
		t.Error("what came down is seen on the way")
	}

	// Strangers over plain HTTP get the page.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(page), "<html") {
		t.Errorf("a stranger: %d %q", resp.StatusCode, page)
	}

	// What is for TLS, or for HTTP/2, is not taken with plain.
	for name, change := range map[string]func(o map[string]any){
		"a name":        func(o map[string]any) { o["name"] = "x.novra.test" },
		"pins":          func(o map[string]any) { o["pins"] = []string{strings.Repeat("ab", 32)} },
		"a CDN":         func(o map[string]any) { o["host"] = "cdn.novra.test" },
		"pieces":        func(o map[string]any) { o["fragment"] = true },
		"stream-up":     func(o map[string]any) { o["mode"] = "stream-up" },
		"a fingerprint": func(o map[string]any) { o["fingerprint"] = "chrome" },
		"no key":        func(o map[string]any) { delete(o, "server_key") },
	} {
		if ch, err := build(t, withOptions(t, *plain, change), 5*time.Second); err == nil {
			ch.Close()
			t.Errorf("plain with %s was taken", name)
		}
	}
}

// XHTTP over HTTP/3: the server listens on the way's port over UDP as
// well, and says so in its answers over TCP, as a site that offers it
// does; links give a chain over HTTP/3, which the client takes over QUIC.
func TestXHTTPOverHTTP3(t *testing.T) {
	var port int
	for range 50 {
		port = freePort(t, false)
		if PortFree("udp", fmt.Sprintf("127.0.0.1:%d", port)) {
			break
		}
	}
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: fmt.Sprintf("127.0.0.1:%d", port), Name: "h3.novra.test", Path: "/h3-secret", HTTP3: true})
	})
	views := ts.Ways()
	if v := views[len(views)-1]; !v.HTTP3 || !slices.Contains(v.Sockets, fmt.Sprintf("udp 127.0.0.1:%d", port)) {
		t.Errorf("the way: %+v", v)
	}
	// Over TCP, the answer says where HTTP/3 is.
	c, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, ServerName: "h3.novra.test"})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: h3.novra.test\r\nConnection: close\r\n\r\n")
	answer, _ := io.ReadAll(c)
	c.Close()
	if !strings.Contains(string(answer), fmt.Sprintf("Alt-Svc: h3=\":%d\"; ma=86400", port)) {
		t.Errorf("no Alt-Svc in the answer over TCP:\n%.400s", answer)
	}

	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var h3 *config.Chain
	for i, c := range p.Chains {
		if c.Stages() == "relay > xhttp:h3 > direct" {
			h3 = &p.Chains[i]
		}
	}
	if h3 == nil {
		t.Fatal("no chain over HTTP/3 in the link")
	}
	withOptions(t, *h3, func(o map[string]any) {
		if o["http3"] != true || o["fragment"] != nil || o["pins"] == nil {
			t.Errorf("the chain over HTTP/3: %v", o)
		}
	})
	dest, body := payloadServer(t, 1<<20)
	ch, err := build(t, *h3, 20*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err != nil || !bytes.Equal(got, body) {
		t.Errorf("over HTTP/3: %d bytes, %v", len(got), err)
	}
}
