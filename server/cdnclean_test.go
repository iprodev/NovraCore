// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
)

// A CDN way's clean addresses: the link has clients try them before the
// CDN's name, which here leads nowhere; and a search of the CDN finds an
// address that carries the way.
func TestTheCDNsCleanAddresses(t *testing.T) {
	// The CDN, on another loopback address than the server's.
	cdnPort := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundCDN, Listen: fmt.Sprintf("127.0.0.1:%d", cdnPort), Host: "cdn.novra.test", Path: "/a-secret-path"})
	})
	caPEM, edgeCert := testCA(t, "cdn.novra.test")
	origin, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", cdnPort))
	edge := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(origin))
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skipf("no listening on 127.0.0.2: %v", err)
	}
	edge.Listener.Close()
	edge.Listener = ln
	edge.TLS = &tls.Config{Certificates: []tls.Certificate{edgeCert}}
	edge.StartTLS()
	defer edge.Close()
	edgePort := ln.Addr().(*net.TCPAddr).Port

	// The way's clean addresses, through the API as the panel puts them.
	clean := []string{"127.0.0.2:" + strconv.Itoa(edgePort)}
	var ways []WayView
	if _, err := ts.call("GET", "/api/inbounds", nil, &ways); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, w := range ways {
		if w.Type == InboundCDN {
			n = w.N
		}
	}
	var w WayView
	if _, err := ts.call("PATCH", fmt.Sprintf("/api/inbounds/%d", n), ChangeWayRequest{Clean: &clean}, &w); err != nil || len(w.Clean) != 1 || w.Clean[0] != clean[0] {
		t.Fatalf("the way's clean addresses: %v %v", w.Clean, err)
	}
	bad := []string{"cdn.example.org"}
	if code, _ := ts.call("PATCH", fmt.Sprintf("/api/inbounds/%d", n), ChangeWayRequest{Clean: &bad}, nil); code != http.StatusBadRequest {
		t.Fatalf("a name for a clean address: %d", code)
	}

	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var cdn config.Chain
	index := -1
	for i, c := range p.Chains {
		if c.Session != nil && c.Session.Type == "cdn" {
			cdn, index = c, i
			break
		}
	}
	if index < 0 {
		t.Fatal("no CDN way in the link")
	}
	// The CDN's name is not to be reached here; its clean address is.
	cdn = withOptions(t, cdn, func(o map[string]any) {
		if s, _ := o["servers"].([]any); len(s) != 1 || s[0] != clean[0] {
			t.Errorf("the link's clean addresses: %v", o["servers"])
		}
		o["server"] = "cdn.novra.test.invalid:" + strconv.Itoa(edgePort)
		o["ca"] = string(caPEM)
		o["fragment"] = false
	})
	dest, body := payloadServer(t, 1<<16)
	ch, err := build(t, cdn, 20*time.Second)
	if err != nil {
		t.Fatalf("through the clean address: %v", err)
	}
	got, err := fetch(t, ch, dest.URL)
	ch.Close()
	if err != nil || string(got) != string(body) {
		t.Fatalf("fetched %d bytes, %v", len(got), err)
	}

	// A search of the CDN: its addresses tried, then the way carried
	// through the one that answered.
	cdn = withOptions(t, cdn, func(o map[string]any) { delete(o, "servers") })
	e := engine.New(engine.Config{Registry: builtin.Registry()})
	sub := e.Subscribe()
	defer sub.Cancel()
	var kept []string
	p.Chains = []config.Chain{cdn}
	if err := e.ScanCDN(p, engine.CDNScanOptions{Chain: -1, Ranges: []string{"127.0.0.2/32", "127.0.0.3/32"}, URL: dest.URL,
		Done: func(_ int, found []string) { kept = found }}); err != nil {
		t.Fatal(err)
	}
	timeout := time.After(60 * time.Second)
	for {
		var u engine.Update
		select {
		case u = <-sub.C:
		case <-timeout:
			t.Fatal("the search did not end")
		}
		if u.CDNScan == nil || u.CDNScan.State == "searching" || u.CDNScan.State == "checking" {
			continue
		}
		if u.CDNScan.State != "done" || len(u.CDNScan.Found) != 1 || u.CDNScan.Found[0].Address != "127.0.0.2" || !u.CDNScan.Found[0].Works {
			t.Fatalf("the search ended %+v", u.CDNScan)
		}
		break
	}
	if len(kept) != 1 || kept[0] != "127.0.0.2" {
		t.Fatalf("kept %v", kept)
	}
}
