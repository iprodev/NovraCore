// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clock is a time tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func testCover(t *testing.T, up ...*httptest.Server) (*cover, *clock) {
	t.Helper()
	clk := &clock{t: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	c := newCover(slog.New(slog.DiscardHandler), clk.now)
	roots := x509.NewCertPool()
	for _, u := range up {
		if u.Certificate() != nil {
			roots.AddCert(u.Certificate())
		}
	}
	c.roots = roots
	return c, clk
}

// ask asks the cover for path as a visitor of name would.
func ask(t *testing.T, front *httptest.Server, name, path string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", front.URL+path, nil)
	req.Host = name
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCoverShowsASiteAsOurs(t *testing.T) {
	var counted atomic.Int32
	var up *httptest.Server
	up = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := strings.TrimPrefix(up.URL, "https://")
		switch r.URL.Path {
		case "/":
			if r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Cf-Connecting-Ip") != "" {
				t.Errorf("the site was told who asks: %v", r.Header)
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			w.Header().Set("Alt-Svc", `h3=":443"`)
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("Set-Cookie", "session=abc; Domain="+h)
			w.Header().Set("Cf-Ray", "8f00-AMS")
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("X-Kept", "yes")
			fmt.Fprintf(w, `<a href="https://%[1]s/a">a</a> <link href="//%[1]s/b.css"> {"u":"https:\/\/%[1]s\/c"} <a href="https://%[1]s0/x">not ours</a> <a href="http://%[1]s/d">d</a> %s`,
				h, strings.Repeat("words ", 400))
		case "/old":
			http.Redirect(w, r, "https://"+h+"/new", http.StatusMovedPermanently)
		case "/count":
			counted.Add(1)
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "counted")
		case "/logo.png":
			w.Header().Set("Content-Type", "image/png")
			w.Write([]byte("\x89PNG https://" + h + "/stays"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	c, clk := testCover(t, up)
	c.set(&Cover{Sites: []string{up.URL}})
	front := httptest.NewServer(c.handler(true))
	defer front.Close()

	resp := ask(t, front, "cover.example", "/")
	page := body(t, resp)
	for _, want := range []string{`href="https://cover.example/a"`, `href="//cover.example/b.css"`, `"https:\/\/cover.example\/c"`, `href="https://cover.example/d"`} {
		if !strings.Contains(page, want) {
			t.Errorf("no %s in\n%.300s", want, page)
		}
	}
	if !strings.Contains(page, strings.TrimPrefix(up.URL, "https://")+"0/x") {
		t.Error("a longer name was taken for the site's")
	}
	for _, h := range []string{"Strict-Transport-Security", "Alt-Svc", "Content-Security-Policy", "Set-Cookie", "Cf-Ray", "Server"} {
		if v := resp.Header.Get(h); v != "" {
			t.Errorf("%s came through: %q", h, v)
		}
	}
	if resp.Header.Get("X-Kept") != "yes" {
		t.Error("the site's own header was lost")
	}
	// Compressed for a browser that takes it.
	req, _ := http.NewRequest("GET", front.URL+"/", nil)
	req.Host = "cover.example"
	req.Header.Set("Accept-Encoding", "gzip")
	if r, err := http.DefaultTransport.RoundTrip(req); err != nil || r.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("not compressed: %v %v", err, r.Header)
	} else {
		r.Body.Close()
	}
	// A picture is not changed.
	if got := body(t, ask(t, front, "cover.example", "/logo.png")); !strings.Contains(got, up.URL+"/stays") {
		t.Errorf("a picture was changed: %q", got)
	}
	// A redirect to the site's own name stays with us.
	if r := ask(t, front, "cover.example", "/old"); r.StatusCode != 301 || r.Header.Get("Location") != "https://cover.example/new" {
		t.Errorf("the redirect: %d %q", r.StatusCode, r.Header.Get("Location"))
	}

	// A page is kept: the site is asked once.
	for range 3 {
		if got := body(t, ask(t, front, "cover.example", "/count")); got != "counted" {
			t.Fatalf("got %q", got)
		}
	}
	if n := counted.Load(); n != 1 {
		t.Errorf("the site was asked %d times", n)
	}
	// After a while it is asked again.
	clk.add(coverFresh + time.Minute)
	body(t, ask(t, front, "cover.example", "/count"))
	if n := counted.Load(); n != 2 {
		t.Errorf("after %v the site was asked %d times", coverFresh, n)
	}
	// When the site does not answer, what was kept is shown still...
	up.Close()
	clk.add(coverFresh + time.Minute)
	if r := ask(t, front, "cover.example", "/count"); r.StatusCode != 200 || body(t, r) != "counted" {
		t.Error("what was kept was not shown when the site did not answer")
	}
	// ... for a while.
	clk.add(coverStale)
	if r := ask(t, front, "cover.example", "/count"); r.StatusCode != http.StatusBadGateway {
		t.Errorf("a week later: %d", r.StatusCode)
	}
	if v := c.view(); len(v.State) != 1 || v.State[0].OK || v.State[0].Error == "" {
		t.Errorf("how the site answered: %+v", v.State)
	}

	// With no sites, the page of the server's own.
	c.set(nil)
	if got := body(t, ask(t, front, "cover.example", "/")); !strings.Contains(got, "<h1>Welcome</h1>") {
		t.Errorf("with no sites: %.200s", got)
	}
}

func TestCoverFollowsWhereASiteLeads(t *testing.T) {
	to := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "here at %s", r.URL.Path)
	}))
	defer to.Close()
	from := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, to.URL+"/", http.StatusMovedPermanently)
	}))
	defer from.Close()
	c, _ := testCover(t, from, to)
	c.set(&Cover{Sites: []string{from.URL}})
	front := httptest.NewServer(c.handler(false))
	defer front.Close()
	if got := body(t, ask(t, front, "cover.example", "/blog")); got != "here at /blog" {
		t.Errorf("got %q", got)
	}
	if v := c.view(); v.State[0].Origin != to.URL || !v.State[0].OK {
		t.Errorf("where it leads: %+v", v.State)
	}
	// A site that is the server itself is not asked.
	if got := body(t, ask(t, front, strings.TrimPrefix(to.URL, "https://"), "/")); !strings.Contains(got, "<h1>Welcome</h1>") {
		t.Errorf("the server itself as its site: %q", got)
	}
}

func TestCoverRotation(t *testing.T) {
	c, clk := testCover(t)
	sites := []string{"https://a.example", "https://b.example", "https://c.example", "https://d.example", "https://e.example"}
	asking := func(name, ip string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host, r.RemoteAddr = name, ip+":4000"
		return r
	}
	// By name: each name keeps its site; the names do not all get one.
	byName := Cover{Sites: sites}
	seen := map[string]bool{}
	for i := range 20 {
		name := fmt.Sprintf("n%d.example", i)
		first := c.pick(byName, asking(name, "198.51.100.1"))
		seen[first] = true
		for j := range 3 {
			clk.add(30 * 24 * time.Hour)
			if got := c.pick(byName, asking(name, fmt.Sprintf("203.0.113.%d", j))); got != first {
				t.Fatalf("%s: %s, then %s", name, first, got)
			}
		}
	}
	if len(seen) < 3 {
		t.Errorf("20 names got only %v", seen)
	}

	// By days: the same within the days, the next site after them.
	every := Cover{Sites: sites, Rotate: RotateDays, Days: 3}
	r := asking("cdn.example", "198.51.100.1")
	before := c.pick(every, r)
	changes := 0
	for range 30 { // 30 days, by the day
		clk.add(24 * time.Hour)
		if now := c.pick(every, r); now != before {
			changes++
			before = now
		}
	}
	if changes < 9 || changes > 11 {
		t.Errorf("in 30 days, every 3 days: %d changes", changes)
	}

	// By visit: a visitor keeps one for the hour; visitors differ.
	byVisit := Cover{Sites: sites, Rotate: RotateVisit}
	seen = map[string]bool{}
	for i := range 20 {
		ip := fmt.Sprintf("198.51.100.%d", i)
		first := c.pick(byVisit, asking("cdn.example", ip))
		seen[first] = true
		if c.pick(byVisit, asking("other.example", ip)) != first {
			t.Error("a visitor got another site in the same hour")
		}
	}
	if len(seen) < 3 {
		t.Errorf("20 visitors got only %v", seen)
	}
	// Behind a CDN, the visitor is who the CDN says.
	a, b := asking("cdn.example", "162.158.0.1"), asking("cdn.example", "162.158.0.1")
	a.Header.Set("CF-Connecting-IP", "198.51.100.7")
	b.Header.Set("CF-Connecting-IP", "198.51.100.7")
	if c.pick(byVisit, a) != c.pick(byVisit, asking("x.example", "198.51.100.7")) || c.pick(byVisit, a) != c.pick(byVisit, b) {
		t.Error("the visitor behind the CDN was not the one it names")
	}
}

func TestCoverValidate(t *testing.T) {
	bad := []Cover{
		{Sites: []string{"ftp://a.example"}},
		{Sites: []string{"https://"}},
		{Sites: []string{"https://a.example/blog"}},
		{Sites: []string{"https://a.example/?q=1"}},
		{Sites: []string{"https://user@a.example"}},
		{Sites: []string{"a.example"}},
		{Sites: []string{"https://A.example", "https://a.example:443/"}},
		{Sites: make([]string, maxCoverSites+1)},
		{Sites: []string{"https://a.example"}, Rotate: "hourly"},
		{Sites: []string{"https://a.example"}, Days: 3},
		{Sites: []string{"https://a.example"}, Rotate: RotateDays, Days: 400},
	}
	for _, c := range bad {
		if c.Validate() == nil {
			t.Errorf("%+v was taken", c)
		}
	}
	good := Cover{Sites: []string{" https://Blog.Example:443/ ", "http://127.0.0.1:8080", "https://[2001:db8::1]:443"}, Rotate: RotateDays}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	good.Normalize()
	if want := []string{"https://blog.example", "http://127.0.0.1:8080", "https://[2001:db8::1]"}; strings.Join(good.Sites, " ") != strings.Join(want, " ") {
		t.Errorf("normalized: %v", good.Sites)
	}
}

// TestCoverThroughTheWays: set by the API, shown by a way, and the way's
// own decoy still before it.
func TestCoverThroughTheWays(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `a cover site at %s <a href="http://%s/next">next</a>`, r.URL.Path, r.Host)
	}))
	defer site.Close()
	cdnPort, xPort := freePort(t, false), freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds,
			Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", cdnPort), Host: "cdn.novra.test", Path: "/a-secret-path"},
			Inbound{Type: InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Address: "127.0.0.1", Path: "/x-secret", Plain: true})
	})
	addr := ts.File().Inbounds[0].Listen
	var v CoverView
	if code, err := ts.call("PUT", "/api/cover", Cover{Sites: []string{site.URL}, Rotate: RotateDays, Days: 14}, &v); err != nil || code != 200 {
		t.Fatalf("PUT /api/cover: %d %v", code, err)
	}
	if v.Rotate != RotateDays || v.Days != 14 || len(v.State) != 1 {
		t.Errorf("as set: %+v", v)
	}
	if f, _ := ReadFile(ts.path); f.Cover == nil || f.Cover.Sites[0] != site.URL {
		t.Errorf("in the file: %+v", f.Cover)
	}
	code, resp := get(t, addr, "/blog")
	if code != 200 || !strings.Contains(resp, "a cover site at /blog") || !strings.Contains(resp, `href="https://novra.test/next"`) {
		t.Errorf("through the TLS way: %d\n%s", code, resp)
	}
	// Behind a CDN that speaks TLS to the visitor, and plain.
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/blog", cdnPort), nil)
	req.Host = "cdn.novra.test"
	req.Header.Set("X-Forwarded-Proto", "https")
	if resp, err := http.DefaultClient.Do(req); err != nil {
		t.Error(err)
	} else if got := body(t, resp); !strings.Contains(got, "a cover site at /blog") || !strings.Contains(got, `href="https://cdn.novra.test/next"`) {
		t.Errorf("through the CDN way: %s", got)
	}
	req, _ = http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d/", xPort), nil)
	req.Host = "plain.novra.test"
	if resp, err := http.DefaultClient.Do(req); err != nil {
		t.Error(err)
	} else if got := body(t, resp); !strings.Contains(got, `href="http://plain.novra.test/next"`) {
		t.Errorf("through the plain XHTTP way: %s", got)
	}
	if code, _ := ts.call("PUT", "/api/cover", Cover{Sites: []string{"https://a.example/path"}}, nil); code != 400 {
		t.Errorf("a site with a path: %d", code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		ts.call("GET", "/api/cover", nil, &v)
		if len(v.State) == 1 && v.State[0].OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the site's state: %+v", v.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// None: the page again.
	var none CoverView
	if code, err := ts.call("PUT", "/api/cover", Cover{}, &none); err != nil || code != 200 || len(none.Sites) != 0 || none.Rotate != "" {
		t.Fatalf("no sites: %d %v %+v", code, err, none)
	}
	if code, resp := get(t, addr, "/"); code != 200 || !strings.Contains(resp, "<h1>Welcome</h1>") {
		t.Errorf("with no sites: %d\n%s", code, resp)
	}
	if f, _ := ReadFile(ts.path); f.Cover != nil {
		t.Errorf("in the file still: %+v", f.Cover)
	}
}

// TestCoverPassesOverASiteThatDoesNotAnswer: the next site that answers
// is shown, rather than an error, until the site answers again.
func TestCoverPassesOverASiteThatDoesNotAnswer(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "the site that answers")
	}))
	defer up.Close()
	down := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	downURL := down.URL
	down.Close()
	c, _ := testCover(t, up)
	conf := &Cover{Sites: []string{downURL, up.URL}}
	c.set(conf)
	front := httptest.NewServer(c.handler(true))
	defer front.Close()
	// Names that would get the site that does not answer.
	var names []string
	for i := 0; len(names) < 3 && i < 100; i++ {
		n := fmt.Sprintf("n%d.example", i)
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = n
		if c.pick(c.config(), r) == downURL {
			names = append(names, n)
		}
	}
	if len(names) < 3 {
		t.Fatal("no names for the first site")
	}
	for _, n := range names {
		if r := ask(t, front, n, "/"); r.StatusCode != 200 || body(t, r) != "the site that answers" {
			t.Errorf("%s: %d", n, r.StatusCode)
		}
	}
}
