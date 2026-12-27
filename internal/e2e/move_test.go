// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// relayWay is a way to the server that a censor can cut: a TCP relay
// whose connections are closed, and which turns everyone away, once shut.
type relayWay struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  []net.Conn
	shut   bool
	made   int
}

func (w *relayWay) connections() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.made
}

func newRelayWay(t *testing.T, target string) *relayWay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &relayWay{ln: ln, target: target}
	t.Cleanup(func() { ln.Close(); w.setShut(true) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			w.mu.Lock()
			shut := w.shut
			w.mu.Unlock()
			if shut {
				c.Close()
				continue
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			w.mu.Lock()
			w.conns = append(w.conns, c, s)
			w.made++
			w.mu.Unlock()
			go func() { io.Copy(s, c); s.Close() }()
			go func() { io.Copy(c, s); c.Close() }()
		}
	}()
	return w
}

func (w *relayWay) setShut(shut bool) {
	w.mu.Lock()
	w.shut = shut
	conns := w.conns
	if shut {
		w.conns = nil
	}
	w.mu.Unlock()
	if shut {
		for _, c := range conns {
			c.Close()
		}
	}
}

// echoServer answers every connection with what it sends.
func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// moveBench is a server with a TLS way, which goes through what a censor
// can shut, and a QUIC way, and the engine connected to it with ways.
type moveBench struct {
	eng  *engine.Engine
	way  *relayWay
	echo string
	st   engine.Status
}

func newMoveBench(t *testing.T, ctx context.Context, ways config.WaysSettings) *moveBench {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, quicPort := loopbackPort(t), loopbackPort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
			{Type: server.InboundQUIC, Listen: fmt.Sprintf("127.0.0.1:%d", quicPort), Address: fmt.Sprintf("127.0.0.1:%d", quicPort), Name: "quic.novra.test"},
		},
		Users: []server.User{hemn},
		State: "state.json",
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	s, err := server.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(sctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("the server: %v", err)
		}
	})
	serving(t, s)

	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing is written for this network, and so the last way is none: it is never beside.
	if len(p.Chains) != 3 || p.Chains[0].Stages() != "relay > tls:whole > direct" || p.Chains[1].Stages() != "relay > quic > direct" || p.Chains[2].Stages() != "relay > quic:own > direct" {
		t.Fatalf("the link's ways: %v", p.Chains)
	}
	// The TLS way goes through what the censor will shut.
	b := &moveBench{way: newRelayWay(t, fmt.Sprintf("127.0.0.1:%d", tlsPort)), echo: echoServer(t)}
	var opts map[string]any
	if err := json.Unmarshal(p.Chains[0].Session.Options, &opts); err != nil {
		t.Fatal(err)
	}
	opts["server"] = b.way.ln.Addr().String()
	stage := *p.Chains[0].Session
	stage.Options, _ = json.Marshal(opts)
	p.Chains[0].Session = &stage

	b.eng = engine.New(engine.Config{Registry: builtin.Registry(), Logger: e2eLogger()})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.eng.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stopEngine(); <-stopped })
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{b.echo}
	settings.Discovery.Enabled = false
	settings.Ways = ways
	if err := b.eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	b.st = waitConnected(t, ctx, b.eng, "")
	if b.st.Chain != "relay > tls:whole > direct" {
		t.Fatalf("connected over %s, not the first way", b.st.Chain)
	}
	return b
}

// echoThrough sends size random bytes through the tunnel to the echo
// server, a chunk every pace, and checks what comes back; during runs
// beside it. It returns how long it took after during began.
func (b *moveBench) echoThrough(t *testing.T, size int, pace time.Duration, during func()) time.Duration {
	t.Helper()
	conn, err := net.Dial("tcp", b.st.SOCKS5)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst, _ := transport.ParseAddress(b.echo)
	if err := socks5.Connect(conn, dst); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	rand.Read(data)
	sent := make(chan error, 1)
	go func() {
		for p := data; len(p) > 0; {
			n := min(len(p), 32<<10)
			if _, err := conn.Write(p[:n]); err != nil {
				sent <- err
				return
			}
			p = p[n:]
			time.Sleep(pace)
		}
		sent <- nil
	}()
	var began atomic.Int64
	began.Store(time.Now().UnixNano())
	if during != nil {
		go func() {
			time.Sleep(300 * time.Millisecond)
			began.Store(time.Now().UnixNano())
			during()
		}()
	}
	conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("the connection did not outlive its way: %v (the engine: %s, %s)", err, b.eng.Status().StateName, b.eng.Status().Error)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what was sent")
	}
	return time.Since(time.Unix(0, began.Load()))
}

// waitStatus waits, for at most within, for the engine's status to be as
// ok says.
func waitStatus(t *testing.T, eng *engine.Engine, what string, within time.Duration, ok func(engine.Status) bool) engine.Status {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		st := eng.Status()
		if ok(st) {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the engine is %s over %q, with %q beside", what, st.StateName, st.Chain, st.Extra)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// One way at a time: a connection open through the tunnel outlives the
// way it began on: the way is shut mid-transfer, the engine connects again
// over the server's other way, the session is taken up there, and every
// byte arrives, once.
func TestAConnectionOutlivesItsWay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	b := newMoveBench(t, ctx, config.WaysSettings{Mode: config.WaysOne})
	b.echoThrough(t, 8<<20, 5*time.Millisecond, func() { b.way.setShut(true) })
	if st := b.eng.Status(); st.Chain != "relay > quic > direct" || len(st.Extra) != 0 {
		t.Errorf("connected over %q with %q beside, not the way left alone", st.Chain, st.Extra)
	}
}

// In standby, the server's other way is kept up beside the one chosen,
// once that held a minute; when the chosen way is shut mid-transfer, the
// other carries the connection at once, and takes the chosen one's place.
func TestStandbyTakesOver(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b := newMoveBench(t, ctx, config.WaysSettings{})
	waitStatus(t, b.eng, "the QUIC way beside", 90*time.Second, func(st engine.Status) bool {
		return len(st.Extra) == 1 && st.Extra[0] == "relay > quic > direct"
	})
	took := b.echoThrough(t, 8<<20, 5*time.Millisecond, func() { b.way.setShut(true) })
	t.Logf("the TLS way shut; the transfer ended %v later", took.Round(time.Millisecond))
	waitStatus(t, b.eng, "the QUIC way in the TLS way's place", 20*time.Second, func(st engine.Status) bool {
		return st.State == engine.StateConnected && st.Chain == "relay > quic > direct"
	})
}

// Split, the session goes over three connections at once: the chosen way's
// and two more of it, once it held a minute, and carries what is sent.
func TestSplitOverSeveralWays(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	b := newMoveBench(t, ctx, config.WaysSettings{Mode: config.WaysSplit, Most: 3})
	waitStatus(t, b.eng, "two more TLS connections beside", 90*time.Second, func(st engine.Status) bool {
		return len(st.Extra) == 2 && st.Extra[0] == "relay > tls:whole > direct" && st.Extra[1] == "relay > tls:whole > direct"
	})
	b.echoThrough(t, 16<<20, 0, nil)
	if n := b.way.connections(); n < 3 {
		t.Errorf("%d connections over the TLS way, want three", n)
	}
}

// waitConnected waits for the engine to be connected, over a chain other
// than not.
func waitConnected(t *testing.T, ctx context.Context, eng *engine.Engine, not string) engine.Status {
	t.Helper()
	for {
		st := eng.Status()
		if st.State == engine.StateConnected && st.Chain != not {
			return st
		}
		if st.State == engine.StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func e2eLogger() *slog.Logger {
	if os.Getenv("NOVRA_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return nil
}
