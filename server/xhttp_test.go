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
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/transport"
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
	d, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			a, err := transport.ParseAddress(addr)
			if err != nil {
				return nil, err
			}
			return d.DialStream(ctx, a)
		},
		DisableKeepAlives: true,
	}}
	resp, err := client.Post(url, "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("u"), n)))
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
