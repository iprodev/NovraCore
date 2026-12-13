// SPDX-License-Identifier: AGPL-3.0-or-later

package httpproxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/iprodev/novracore/internal/transport"
)

// dialer dials directly, and remembers where to.
type dialer struct {
	mu    sync.Mutex
	asked []string
}

func (d *dialer) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, dst.String())
	d.mu.Unlock()
	var nd net.Dialer
	return nd.DialContext(ctx, "tcp", dst.String())
}

func serve(t *testing.T, s *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return ln.Addr().String()
}

func TestForwardsAndConnects(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("the proxy's credentials went on to the site")
		}
		fmt.Fprintf(w, "hello %s", r.URL.Path)
	}))
	defer site.Close()
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "secret")
	}))
	defer tls.Close()

	d := &dialer{}
	proxy := serve(t, &Server{Dialer: d, Username: "u", Password: "p:w"})
	through := func(user *url.Userinfo) *http.Client {
		return &http.Client{Transport: &http.Transport{
			Proxy:           http.ProxyURL(&url.URL{Scheme: "http", Host: proxy, User: user}),
			TLSClientConfig: tls.Client().Transport.(*http.Transport).TLSClientConfig,
		}}
	}
	c := through(url.UserPassword("u", "p:w"))

	// Plain http://, twice on one connection to the proxy.
	for _, path := range []string{"/a", "/b"} {
		resp, err := c.Get(site.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "hello "+path {
			t.Errorf("%s: %q", path, body)
		}
	}
	// https:// by CONNECT.
	resp, err := c.Get(tls.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "secret" {
		t.Errorf("through CONNECT: %q", body)
	}

	// Without the credentials, or with others.
	for _, user := range []*url.Userinfo{nil, url.UserPassword("u", "no")} {
		resp, err := through(user).Get(site.URL + "/c")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%v: %s", user, resp.Status)
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.asked) != 3 {
		t.Errorf("dialed %v", d.asked)
	}
}

// A CONNECT whose client sends before the answer loses nothing; one to
// where nothing listens is answered 502.
func TestConnectByHand(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	proxy := serve(t, &Server{Dialer: &dialer{}})

	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nearly", echo.Addr(), echo.Addr())
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, " 200 ") {
		t.Fatalf("answer %q, %v", line, err)
	}
	br.ReadString('\n') // the empty line
	got := make([]byte, 5)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "early" {
		t.Errorf("echoed %q, %v", got, err)
	}

	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	nowhere := closed.Addr().String()
	closed.Close()
	c2, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	fmt.Fprintf(c2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", nowhere, nowhere, base64.StdEncoding.EncodeToString([]byte("x:y")))
	line, _ = bufio.NewReader(c2).ReadString('\n')
	if !strings.Contains(line, " 502 ") {
		t.Errorf("to nowhere: %q", line)
	}
}
