// SPDX-License-Identifier: AGPL-3.0-or-later

package hostweb_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/hostweb/hostwebtest"
)

// Requests made by the host: a body sent, an answer that comes in pieces
// and as it is read, headers both ways, a request given up by its
// context, and one that fails.
func TestBridge(t *testing.T) {
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo":
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Got", r.Header.Get("X-Sent"))
			w.Write(bytes.ToUpper(b))
		case "/stream":
			w.Header().Set("Content-Type", "text/event-stream")
			for i := range 3 {
				io.WriteString(w, strings.Repeat(string(rune('a'+i)), 10))
				w.(http.Flusher).Flush()
				time.Sleep(20 * time.Millisecond)
			}
		case "/forever":
			w.(http.Flusher).Flush()
			select {
			case <-r.Context().Done():
			case <-stop:
			}
		}
	}))
	defer srv.Close()
	defer close(stop)
	host := hostwebtest.New(nil)
	// Where the url names somewhere else, the host connects to address.
	rt := host.Bridge.For(strings.TrimPrefix(srv.URL, "http://"), false)
	url := "http://example.invalid:" + srv.URL[strings.LastIndex(srv.URL, ":")+1:]

	req, _ := http.NewRequest(http.MethodPost, url+"/echo", strings.NewReader("hello"))
	req.Header.Set("X-Sent", "yes")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "HELLO" || resp.StatusCode != 200 || resp.Header.Get("X-Got") != "yes" {
		t.Errorf("echo: %d %q %v", resp.StatusCode, b, resp.Header)
	}

	req, _ = http.NewRequest(http.MethodGet, url+"/stream", nil)
	resp, err = rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, err = io.ReadAll(resp.Body)
	if string(b) != "aaaaaaaaaabbbbbbbbbbcccccccccc" || err != nil || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Errorf("stream: %q %v %v", b, err, resp.Header)
	}

	ctx, cancel := context.WithCancel(context.Background())
	req, _ = http.NewRequestWithContext(ctx, http.MethodGet, url+"/forever", nil)
	resp, err = rt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		_, err := io.ReadAll(resp.Body)
		read <- err
	}()
	cancel()
	select {
	case err := <-read:
		if err == nil {
			t.Error("a request given up ended whole")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a request given up goes on")
	}

	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1:1/", nil)
	if _, err := host.Bridge.For("", false).RoundTrip(req); err == nil {
		t.Error("a request nobody answers did not fail")
	}
}
