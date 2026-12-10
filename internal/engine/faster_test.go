// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// slowRelay passes TCP connections on to target, each piece of either
// direction delay after it came: a way to an endpoint that is far away.
func slowRelay(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	type piece struct {
		at   time.Time
		data []byte
	}
	pass := func(dst, src net.Conn) {
		pieces := make(chan piece, 1024)
		go func() {
			defer close(pieces)
			for {
				buf := make([]byte, 32<<10)
				n, err := src.Read(buf)
				if n > 0 {
					pieces <- piece{time.Now().Add(delay), buf[:n]}
				}
				if err != nil {
					return
				}
			}
		}()
		defer dst.Close()
		for p := range pieces {
			time.Sleep(time.Until(p.at))
			if _, err := dst.Write(p.data); err != nil {
				src.Close()
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			far, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go pass(far, c)
			go pass(c, far)
		}
	}()
	return ln.Addr().String()
}

// WARP over MASQUE over HTTP/2 connected through a way that is slow: a
// faster way, another endpoint, is found while connected, and the
// connection moves to it, which is remembered for the network. Asked
// again, it stays.
func TestAFasterWayIsMovedTo(t *testing.T) {
	ctx := context.Background()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	peer := testpeer.StartMASQUE(t, &key.PublicKey)
	slow := slowRelay(t, peer.EndpointH2, 100*time.Millisecond)
	options, _ := json.Marshal(map[string]any{
		"private_key": base64.StdEncoding.EncodeToString(der), "endpoint": slow,
		"addresses": []string{"10.9.0.2"}, "pins": []string{peer.Pin}, "dns": []string{"10.9.0.1"},
		// The ClientHello whole: in pieces, it takes longer than the
		// slow way adds.
		"fragment": false,
	})
	p := config.Profile{Schema: config.SchemaVersion, ID: "warp", Name: "WARP", Chains: []config.Chain{{
		Exit: config.Stage{Type: exit.WarpMASQUEH2Name, Options: options}, Carrier: config.Stage{Type: carrier.DirectName},
	}}}
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, exit.WarpMASQUEH2Spec} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var logged lockedBuffer
	e := New(Config{
		Registry: reg, Memory: st, Network: func() string { return "net-1" },
		Logger: slog.New(slog.NewTextHandler(&logged, nil)),
	})
	fast := netip.MustParseAddrPort(peer.EndpointH2)
	e.masqueCandidates = func(bool) []netip.AddrPort { return []netip.AddrPort{fast} }
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { e.Run(runCtx); close(done) }()
	defer func() { cancel(); <-done }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{"10.9.0.1:80"}
	if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)

	r, err := e.Faster(ctx)
	if err != nil {
		t.Fatalf("%v\n%s", err, logged.String())
	}
	t.Logf("%+v", r)
	if !r.Moved || r.Chain != 0 || !strings.HasPrefix(r.Way, slow+", ") || !strings.HasPrefix(r.Fastest, peer.EndpointH2+", ") ||
		r.WayMS <= r.FastestMS || r.Tried == 0 || r.Answered == 0 || r.Error != "" {
		t.Fatalf("what was found: %+v\n%s", r, logged.String())
	}
	if after := e.Status(); after.State != StateConnected || after.Chain != s.Chain {
		t.Errorf("after the move: %+v", after)
	}
	found := st.RecallFound("warp", "net-1", "mq "+p.Chains[0].Digest())
	if len(found) != 1 || !strings.Contains(found[0], peer.EndpointH2) {
		t.Errorf("remembered %q", found)
	}
	if !strings.Contains(logged.String(), "moved to the faster way") {
		t.Errorf("the log does not say so:\n%s", logged.String())
	}

	// Traffic goes through the chain the faster way, and the chain is
	// watched: it is not taken for lost.
	conn, code := throughProxy(t, s.SOCKS5, "10.9.0.1:80")
	if conn == nil {
		t.Fatalf("the proxy refused with %d\n%s", code, logged.String())
	}
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: 10.9.0.1\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	conn.Close()
	if string(body) != testpeer.Body {
		t.Errorf("through the tunnel: %d bytes", len(body))
	}

	// Nothing is faster than the way in use now.
	again, err := e.Faster(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if again.Moved || !strings.HasPrefix(again.Way, peer.EndpointH2+", ") {
		t.Errorf("asked again: %+v", again)
	}
	if s := e.Status(); s.State != StateConnected {
		t.Errorf("at the end: %+v", s)
	}
}
