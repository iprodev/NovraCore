// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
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

// A connection open through the tunnel outlives the way it began on: the
// way is shut mid-transfer, the engine moves to the server's other way,
// the session is taken up there, and every byte arrives, once.
func TestAConnectionOutlivesItsWay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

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
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test"},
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
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("the server: %v", err)
		}
	}()
	time.Sleep(100 * time.Millisecond)

	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Chains) != 2 || p.Chains[0].Stages() != "relay > tls > direct" || p.Chains[1].Stages() != "relay > quic > direct" {
		t.Fatalf("the link's ways: %v", p.Chains)
	}
	// The TLS way goes through what the censor will shut.
	way := newRelayWay(t, fmt.Sprintf("127.0.0.1:%d", tlsPort))
	var opts map[string]any
	if err := json.Unmarshal(p.Chains[0].Session.Options, &opts); err != nil {
		t.Fatal(err)
	}
	opts["server"] = way.ln.Addr().String()
	stage := *p.Chains[0].Session
	stage.Options, _ = json.Marshal(opts)
	p.Chains[0].Session = &stage

	echo := echoServer(t)
	eng := engine.New(engine.Config{Registry: builtin.Registry()})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stopEngine(); <-stopped }()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo}
	settings.Discovery.Enabled = false
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	st := waitConnected(t, ctx, eng, "")
	if st.Chain != "relay > tls > direct" {
		t.Fatalf("connected over %s, not the first way", st.Chain)
	}

	conn, err := net.Dial("tcp", st.SOCKS5)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	dst, _ := transport.ParseAddress(echo)
	if err := socks5.Connect(conn, dst); err != nil {
		t.Fatal(err)
	}

	const size = 8 << 20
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
			time.Sleep(5 * time.Millisecond)
		}
		sent <- nil
	}()
	shut := time.AfterFunc(300*time.Millisecond, func() { way.setShut(true) })
	defer shut.Stop()

	conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	got := make([]byte, size)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("the connection did not outlive its way: %v (the engine: %s, %s)", err, eng.Status().StateName, eng.Status().Error)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what was sent")
	}
	if st := eng.Status(); st.Chain != "relay > quic > direct" {
		t.Errorf("connected over %q, not the way left", st.Chain)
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
