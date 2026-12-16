// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"testing"
)

// site serves TLS for localhost with a certificate from a CA of its own,
// which checks trust; with tls12, TLS 1.2 alone.
func site(t *testing.T, tls12 bool) int {
	t.Helper()
	caPEM, cert := testCA(t, "localhost")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	if realityRoots == nil {
		realityRoots = x509.NewCertPool()
		t.Cleanup(func() { realityRoots = nil })
	}
	realityRoots.AppendCertsFromPEM(caPEM)
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	if tls12 {
		cfg.MaxVersion = tls.VersionTLS12
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestRealityScanAndWatch(t *testing.T) {
	good, old := site(t, false), site(t, true)
	dead := freePort(t, false)
	ctx := context.Background()

	s := &Server{}
	got, err := s.ScanReality(ctx, RealityScan{Targets: []string{
		"localhost:" + strconv.Itoa(dead), "localhost:" + strconv.Itoa(old), "https://localhost:" + strconv.Itoa(good) + "/",
	}})
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	if c := got[0]; !c.Fit || !c.TLS13 || !c.H2 || !c.X25519 || !c.CertValid || c.MS <= 0 || c.Target != "localhost:"+strconv.Itoa(good) {
		t.Errorf("the good site, first: %+v", c)
	}
	for _, c := range got[1:] {
		if c.Fit || c.Reason == "" {
			t.Errorf("not fit, and why: %+v", c)
		}
	}
	if _, err := s.ScanReality(ctx, RealityScan{Targets: []string{"a b"}}); err == nil {
		t.Error("a site that is no site")
	}

	// A watched way whose target is down moves to its spare after three
	// checks, keeping its old names; its old target becomes a spare.
	realityPort := freePort(t, false)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append(f.Inbounds, Inbound{Type: InboundReality, Listen: fmt.Sprintf("127.0.0.1:%d", realityPort), Address: fmt.Sprintf("127.0.0.1:%d", realityPort),
			Target: "localhost:" + strconv.Itoa(dead), ServerNames: []string{"old.example"},
			Spares: []string{"localhost:" + strconv.Itoa(old), "localhost:" + strconv.Itoa(good)}, Watch: true})
	})
	for range 3 {
		ts.checkRealityTargets(ctx)
	}
	var views []RealityWatchView
	if _, err := ts.call("GET", "/api/reality", nil, &views); err != nil || len(views) != 1 {
		t.Fatalf("%v %v", views, err)
	}
	v := views[0]
	if v.Target != "localhost:"+strconv.Itoa(good) || len(v.Moves) != 1 || v.Moves[0].To != v.Target || !v.OK {
		t.Fatalf("not moved to the good spare: %+v", v)
	}
	if len(v.Names) != 2 || v.Names[0] != "localhost" || v.Names[1] != "old.example" {
		t.Errorf("names: %v", v.Names)
	}
	if len(v.Spares) != 2 || v.Spares[1] != "localhost:"+strconv.Itoa(dead) {
		t.Errorf("spares: %v", v.Spares)
	}

	// Spares only for reality, and each a site.
	var w WayView
	if _, err := ts.call("POST", "/api/inbounds", WaySpec{Type: "tls"}, &w); err != nil {
		t.Fatal(err)
	}
	spares := []string{"www.example.com"}
	if code, _ := ts.call("PATCH", fmt.Sprintf("/api/inbounds/%d", w.N), ChangeWayRequest{Spares: &spares}, nil); code != 400 {
		t.Errorf("spares on a TLS way: %d", code)
	}
}
