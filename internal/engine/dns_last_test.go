// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// gateWay passes a TCP way on while open is true, and turns every
// connection away at once while it is false: a way that is blocked.
func gateWay(t *testing.T, target string) (string, *atomic.Bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var open atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if !open.Load() {
				c.Close()
				continue
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go func() { io.Copy(s, c); s.Close() }()
			go func() { io.Copy(c, s); c.Close() }()
		}
	}()
	return ln.Addr().String(), &open
}

// A way over DNS is taken only while no other way works, wherever it
// stands in the profile: connecting, the others are tried first; on it,
// the first other way that works again takes the session over, what is
// open through the tunnel going on.
func TestDNSIsTheLastWay(t *testing.T) {
	defer func(first, look, offDNS, rest time.Duration) {
		setKnobs(func() { bestFirst, bestLook, bestOffDNS, extraRest = first, look, offDNS, rest })
	}(bestFirst, bestLook, bestOffDNS, extraRest)
	setKnobs(func() {
		bestFirst, bestLook, bestOffDNS, extraRest = 300*time.Millisecond, 100*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, dnsPort := freePort(t), freePort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		// DNS first, as its owner may have put it.
		Inbounds: []server.Inbound{
			{Type: server.InboundDNS, Listen: fmt.Sprintf("127.0.0.1:%d", dnsPort), Zone: "t.novra.test", Resolvers: []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}},
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
		},
		Users: []server.User{hemn},
		State: "state.json",
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	srv, err := server.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(sctx) }()
	defer func() { stop(); <-done }()
	time.Sleep(100 * time.Millisecond)

	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Chains) != 2 || !p.Chains[0].OverDNS() || p.Chains[1].OverDNS() {
		t.Fatalf("the link's ways: %d, the first over DNS %v", len(p.Chains), len(p.Chains) > 0 && p.Chains[0].OverDNS())
	}
	// The TLS way goes through a gate that can be shut.
	var opts map[string]any
	if err := json.Unmarshal(p.Chains[1].Session.Options, &opts); err != nil {
		t.Fatal(err)
	}
	gate, open := gateWay(t, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	opts["server"] = gate
	stage := *p.Chains[1].Session
	stage.Options, _ = json.Marshal(opts)
	p.Chains[1].Session = &stage
	tls, dns := p.Chains[1].Stages(), p.Chains[0].Stages()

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

	for _, mode := range []string{config.WaysOne, config.WaysStandby} {
		t.Run(mode, func(t *testing.T) {
			mem, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			e := New(Config{Registry: builtin.Registry(), Memory: mem, Network: func() string { return "wifi:home" }})
			ectx, stopEngine := context.WithCancel(ctx)
			stopped := make(chan struct{})
			go func() { e.Run(ectx); close(stopped) }()
			defer func() { stopEngine(); <-stopped }()
			settings := config.DefaultSettings()
			settings.SOCKS5.Listen = "127.0.0.1:0"
			settings.Health.Targets = []string{echo.Addr().String()}
			settings.Discovery.Enabled = false
			settings.Ways = config.WaysSettings{Mode: mode}
			connected := func() {
				t.Helper()
				for st := e.Status(); st.State != StateConnected; st = e.Status() {
					if st.State == StateFailed || ctx.Err() != nil {
						t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
					}
					time.Sleep(20 * time.Millisecond)
				}
			}

			// Both ways work: TLS is taken, though DNS comes first.
			open.Store(true)
			if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
				t.Fatal(err)
			}
			connected()
			if got := e.Status().Chain; got != tls {
				t.Fatalf("both ways working, connected over %s", got)
			}
			if e.out.overDNS() {
				t.Error("over TLS, names would be asked as over DNS")
			}
			if err := e.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}

			// TLS blocked: DNS is taken.
			open.Store(false)
			if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
				t.Fatal(err)
			}
			connected()
			if got := e.Status().Chain; got != dns {
				t.Fatalf("TLS blocked, connected over %s", got)
			}
			if !e.out.overDNS() {
				t.Error("over DNS, names would be asked over HTTPS")
			}
			conn, err := net.Dial("tcp", e.Status().SOCKS5)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := socksConnect(conn, echo.Addr().String()); err != nil {
				t.Fatal(err)
			}
			if err := echoOnce(conn, "over DNS"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Second)
			if got := e.Status().Chain; got != dns {
				t.Fatalf("TLS still blocked, moved to %s", got)
			}

			// TLS works again: it takes the session over.
			open.Store(true)
			start := time.Now()
			for e.Status().Chain != tls {
				if time.Since(start) > 30*time.Second {
					t.Fatalf("TLS working again, still over %s", e.Status().Chain)
				}
				time.Sleep(50 * time.Millisecond)
			}
			t.Logf("TLS took the session over %v after it worked again", time.Since(start).Round(time.Millisecond))
			if e.out.overDNS() {
				t.Error("moved to TLS, names would still be asked as over DNS")
			}
			if err := echoOnce(conn, "over TLS"); err != nil {
				t.Errorf("what was open did not outlive the move: %v", err)
			}
			if mode == config.WaysOne {
				if got := mem.Recall(p.ID, "wifi:home"); got != p.Chains[1].Digest() {
					t.Errorf("remembered %q, not the TLS way", got)
				}
			}
			if err := e.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
