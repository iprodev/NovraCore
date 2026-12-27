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
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// countingWay passes a TCP way on, and counts the connections made over
// it and those open.
func countingWay(t *testing.T, target string) (string, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var made, open atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			made.Add(1)
			open.Add(1)
			var ended atomic.Int32
			end := func() {
				if ended.Add(1) == 2 {
					open.Add(-1)
				}
			}
			go func() { io.Copy(s, c); s.Close(); end() }()
			go func() { io.Copy(c, s); c.Close(); end() }()
		}
	}()
	return ln.Addr().String(), &made, &open
}

// The engine renews its way's connection now and then: a real server
// takes the session up over each new one, the old ones close, and what
// is open through the tunnel goes on. With ways.renew "off", the one
// connection stays.
func TestWaysAreRenewed(t *testing.T) {
	defer func(r transport.Renewal) { renewal = r }(renewal)
	renewal = transport.Renewal{After: [2]time.Duration{400 * time.Millisecond, 500 * time.Millisecond}}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort := freePort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}}},
		Users:    []server.User{hemn},
		State:    "state.json",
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
	var opts map[string]any
	if err := json.Unmarshal(p.Chains[0].Session.Options, &opts); err != nil {
		t.Fatal(err)
	}
	way, made, open := countingWay(t, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	opts["server"] = way
	stage := *p.Chains[0].Session
	stage.Options, _ = json.Marshal(opts)
	p.Chains[0].Session = &stage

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

	t.Run("lanes", func(t *testing.T) {
		// Two lanes by default: two connections, each a session, the
		// second once the first held (heldAfter).
		saved := heldAfter
		heldAfter = 300 * time.Millisecond
		defer func() { heldAfter = saved }()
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
		settings.Ways = config.WaysSettings{Mode: config.WaysOne, Renew: config.RenewOff}
		before := made.Load()
		if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		for st := e.Status(); st.State != StateConnected; st = e.Status() {
			if st.State == StateFailed || ctx.Err() != nil {
				t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
			}
			time.Sleep(20 * time.Millisecond)
		}
		// The lane is opened a few seconds after the first held
		// (heldAfter, then laneAfter).
		deadline := time.Now().Add(10 * time.Second)
		for made.Load()-before < 2 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		var conns []net.Conn
		for i := range 4 {
			conn, err := net.Dial("tcp", e.Status().SOCKS5)
			if err != nil {
				t.Fatal(err)
			}
			conns = append(conns, conn)
			if err := socksConnect(conn, echo.Addr().String()); err != nil {
				t.Fatal(err)
			}
			if err := echoOnce(conn, fmt.Sprintf("stream %d", i)); err != nil {
				t.Fatal(err)
			}
		}
		for _, c := range conns {
			c.Close()
		}
		if n := made.Load() - before; n != 2 {
			t.Errorf("%d connections over the way, want 2: one a lane", n)
		}
		if err := e.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
	})

	for _, renew := range []string{"", config.RenewOff} {
		t.Run("renew="+renew, func(t *testing.T) {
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
			settings.Ways = config.WaysSettings{Mode: config.WaysOne, Renew: renew, Lanes: 1}
			before := made.Load()
			if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
				t.Fatal(err)
			}
			for st := e.Status(); st.State != StateConnected; st = e.Status() {
				if st.State == StateFailed || ctx.Err() != nil {
					t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
				}
				time.Sleep(20 * time.Millisecond)
			}
			conn, err := net.Dial("tcp", e.Status().SOCKS5)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := socksConnect(conn, echo.Addr().String()); err != nil {
				t.Fatal(err)
			}
			for i := range 40 {
				if err := echoOnce(conn, fmt.Sprintf("message %d", i)); err != nil {
					t.Fatalf("message %d: %v", i, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			n := made.Load() - before
			if renew == "" && n < 3 {
				t.Errorf("%d connections over the way in 2 s; it was not renewed", n)
			}
			if renew == config.RenewOff && n != 1 {
				t.Errorf("%d connections over the way, renewal off; want 1", n)
			}
			if st := e.Status(); st.State != StateConnected {
				t.Errorf("the engine is %s", st.StateName)
			}
			deadline := time.Now().Add(3 * time.Second)
			for open.Load() > 1 && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			if o := open.Load(); o > 1 {
				t.Errorf("%d connections open; the old ones were not closed", o)
			}
			t.Logf("%d connections over the way", n)
			if err := e.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}
