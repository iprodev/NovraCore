// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/phase"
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
	of := func(way string) (all []string) {
		for _, form := range hellos.Straight {
			all = append(all, "relay > "+way+":"+form+" > direct")
		}
		return all
	}
	want := slices.Concat(of("tls"), []string{"relay > noise-kcp > dns > dns"}, of("xhttp"), []string{"relay > xhttp:pieces > direct"})
	if !slices.Equal(ways, want) {
		t.Fatalf("the ways of the link: %q", ways)
	}
	whole, sni := slices.Index(ways, "relay > xhttp:whole > direct"), slices.Index(ways, "relay > xhttp:sni > direct")
	// The link's address carries the port the server listens on.
	xhttp := p.Chains[whole]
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
		return withOptions(t, p.Chains[len(p.Chains)-1], func(o map[string]any) {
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
		"direct, in tiny pieces":     p.Chains[sni],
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
// does; links give two chains over HTTP/3, which the client takes over QUIC:
// one that begins as a call does, and one that does not.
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

	// What goes first there is chosen, each a way of its own in the link, in one order;
	// a STUN request and nothing if nothing is.
	n := len(views)
	inLink := func() (over3 []config.Chain, forms []string) {
		t.Helper()
		link, err := ts.UserLink("alice")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := config.DecodeLink(link)
		own := 0
		for _, c := range p.Chains {
			switch {
			case !strings.HasPrefix(c.Stages(), "relay > xhttp:h3"):
			case c.BeginsWithOwn():
				own++ // whatever is chosen (TestWaysBehindWhatIsWrittenForTheNetwork)
			default:
				over3, forms = append(over3, c), append(forms, c.Session.Form())
			}
		}
		if own != 1 {
			t.Errorf("%d ways begin with what is written for a network", own)
		}
		return over3, forms
	}
	if _, forms := inLink(); !slices.Equal(forms, []string{config.FormH3STUN, config.FormH3}) || !slices.Equal(views[n-1].HTTP3First, []string{"stun", "whole"}) {
		t.Errorf("with nothing chosen the link has %v, and the way says %v", forms, views[n-1].HTTP3First)
	}
	open, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{InsecureSkipVerify: true, ServerName: "h3.novra.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	for _, c := range []struct{ first, forms []string }{
		{[]string{"dns"}, []string{config.FormH3DNS}},
		{[]string{"whole", "stun"}, []string{config.FormH3STUN, config.FormH3}},
		{[]string{}, []string{config.FormH3STUN, config.FormH3}},
		{[]string{"whole", "dns", "stun"}, []string{config.FormH3STUN, config.FormH3DNS, config.FormH3}},
	} {
		if _, err := ts.ChangeWay(n, ChangeWayRequest{HTTP3First: &c.first}); err != nil {
			t.Fatal(err)
		}
		if _, forms := inLink(); !slices.Equal(forms, c.forms) {
			t.Errorf("with %v first the link has %v", c.first, forms)
		}
	}
	for _, bad := range [][]string{{"quic"}, {"own"}, {"dns", "dns"}} {
		if _, err := ts.ChangeWay(n, ChangeWayRequest{HTTP3First: &bad}); err == nil {
			t.Errorf("%v was taken", bad)
		}
	}
	// It is the links' alone: the way was not stopped for it.
	fmt.Fprint(open, "GET / HTTP/1.1\r\nHost: h3.novra.test\r\nConnection: close\r\n\r\n")
	if answer, _ := io.ReadAll(open); len(answer) == 0 {
		t.Error("the way was started anew for what its links say")
	}

	over3, _ := inLink()
	dest, body := payloadServer(t, 1<<20)
	for _, c := range over3 {
		form := c.Session.Form()
		first := make(chan []byte, 3)
		by := udpTap(t, fmt.Sprintf("127.0.0.1:%d", port), first)
		c = withOptions(t, c, func(o map[string]any) {
			if o["http3"] != true || o["fragment"] != nil || o["pins"] == nil {
				t.Errorf("the chain in the form %s: %v", form, o)
			}
			o["server"] = by
		})
		steps := phase.New()
		ctx, cancel := context.WithTimeout(phase.With(context.Background(), steps), 20*time.Second)
		ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{}, c)
		cancel()
		if err != nil {
			t.Fatalf("%s: %v", form, err)
		}
		got, err := fetch(t, ch, dest.URL)
		own, _ := ch.Stages()[1].(transport.Hearing).Own()
		ch.Close()
		if err != nil || !bytes.Equal(got, body) {
			t.Errorf("%s: %d bytes, %v", form, len(got), err)
		}
		if !steps.Done(phase.Handshake) || own.Count.PacketsUp == 0 || own.Count.BytesDown < 1<<20 {
			t.Errorf("%s: what is told of it: %s; %+v", form, steps, own.Count)
		}
		var began []string
		for range 3 {
			b := <-first
			switch {
			case len(b) == 96 && bytes.Equal(b[:8], []byte{0, 1, 0, 76, 0x21, 0x12, 0xa4, 0x42}):
				began = append(began, "STUN")
			case len(b) > 12 && len(b) < 100 && bytes.Equal(b[2:12], []byte{1, 0x20, 0, 1, 0, 0, 0, 0, 0, 1}):
				began = append(began, "DNS")
			case b[0]&0xc0 == 0xc0 && len(b) >= 1200:
				began = append(began, "QUIC")
			default:
				began = append(began, fmt.Sprintf("%x", b))
			}
		}
		want := map[string][]string{config.FormH3: {"QUIC", "QUIC", "QUIC"}, config.FormH3STUN: {"STUN", "STUN", "QUIC"}, config.FormH3DNS: {"DNS", "QUIC", "QUIC"}}[form]
		if !slices.Equal(began, want) {
			t.Errorf("%s begins with %v", form, began)
		}
	}

	// STUN and DNS go ahead of HTTP/3 alone, and nothing else does.
	for what, bad := range map[string]func(o map[string]any){
		"over TCP":       func(o map[string]any) { delete(o, "http3") },
		"something else": func(o map[string]any) { o["first"] = "uneven" },
		"behind a decoy": func(o map[string]any) { o["host"], o["hello"] = "a.test", map[string]any{"as": "decoy"} },
	} {
		if ch, err := build(t, withOptions(t, over3[0], bad), 5*time.Second); !errors.Is(err, transport.ErrBadOptions) {
			t.Errorf("%s: %v", what, err)
			if ch != nil {
				ch.Close()
			}
		}
	}
}

// udpTap is an address whose datagrams go to the one given and back, the first
// of one client's in first.
func udpTap(t *testing.T, to string, first chan []byte) string {
	t.Helper()
	near, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	far, err := net.Dial("udp", to)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { near.Close(); far.Close() })
	var client atomic.Pointer[net.Addr]
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := near.ReadFrom(b)
			if err != nil {
				return
			}
			client.Store(&from)
			select {
			case first <- bytes.Clone(b[:n]):
			default:
			}
			far.Write(b[:n])
		}
	}()
	go func() {
		b := make([]byte, 2048)
		for {
			n, err := far.Read(b)
			if err != nil {
				return
			}
			near.WriteTo(b[:n], *client.Load())
		}
	}()
	return near.LocalAddr().String()
}
