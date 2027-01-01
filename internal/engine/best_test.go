// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// slowWay passes a TCP way on, each read held back by delay: a way that is
// up, and slow.
func slowWay(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	pass := func(dst, src net.Conn) {
		defer dst.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				time.Sleep(delay)
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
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
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go pass(s, c)
			go pass(c, s)
		}
	}()
	return ln.Addr().String()
}

// portsGiven are the ports freePort gave: one given once is not given again, or
// two ways of a server might be on the same.
var portsGiven sync.Map

// freePort is one that nothing is on, below those that systems give connections to go from: one
// of these may have it by the time it is listened on.
func freePort(t *testing.T) int {
	t.Helper()
	for range 200 {
		port := 12000 + rand.IntN(20000)
		if _, given := portsGiven.LoadOrStore(port, true); given {
			continue
		}
		at := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp", at)
		if err != nil {
			continue
		}
		ln.Close()
		if pc, err := net.ListenPacket("udp", at); err == nil {
			pc.Close()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// Connected over the first way, a slow one, the engine measures the ways,
// moves the session to the faster, with what is open through the tunnel
// going on, and remembers it for the network.
func TestTheBestWay(t *testing.T) {
	defer func(first, look, slow, again, spaced time.Duration) {
		setKnobs(func() { bestFirst, bestLook, bestSlow, bestAgain, bestSpaced = first, look, slow, again, spaced })
	}(bestFirst, bestLook, bestSlow, bestAgain, bestSpaced)
	// The way in use, through its slow road, answers later than this.
	setKnobs(func() {
		bestFirst, bestLook, bestSlow, bestAgain, bestSpaced = 300*time.Millisecond, 100*time.Millisecond, 30*time.Millisecond, 100*time.Millisecond, 10*time.Millisecond
	})
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, quicPort := freePort(t), freePort(t)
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
	srv, err := server.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(sctx) }()
	defer func() { stop(); <-done }()
	serving(t, srv)

	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	// The TLS way, first, goes through a slow road.
	var opts map[string]any
	if err := json.Unmarshal(p.Chains[0].Session.Options, &opts); err != nil {
		t.Fatal(err)
	}
	opts["server"] = slowWay(t, fmt.Sprintf("127.0.0.1:%d", tlsPort), 40*time.Millisecond)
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
	settings.Ways = config.WaysSettings{Mode: config.WaysOne}
	if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for st := e.Status(); st.State != StateConnected; st = e.Status() {
		if st.State == StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st := e.Status(); st.Chain != "relay > tls:whole > direct" {
		t.Fatalf("connected over %s, not the first way", st.Chain)
	}

	// A connection open through the tunnel before the move.
	conn, err := net.Dial("tcp", e.Status().SOCKS5)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := socksConnect(conn, echo.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(conn, "before"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(30 * time.Second)
	for e.Status().Chain != "relay > quic > direct" {
		if time.Now().After(deadline) {
			t.Fatalf("still over %s", e.Status().Chain)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err := echoOnce(conn, "after"); err != nil {
		t.Fatalf("what was open did not outlive the move: %v", err)
	}
	if got := mem.Recall(p.ID, "wifi:home"); got != p.Chains[1].Digest() {
		t.Errorf("remembered %q, not the QUIC way", got)
	}
}

func socksConnect(conn net.Conn, target string) error {
	host, portText, _ := net.SplitHostPort(target)
	var port int
	fmt.Sscan(portText, &port)
	ip := net.ParseIP(host).To4()
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return err
	}
	req := append([]byte{5, 1, 0, 1}, ip...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return err
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[1] != 0 {
		return fmt.Errorf("refused: %d", resp[1])
	}
	return nil
}

func echoOnce(conn net.Conn, text string) error {
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})
	if _, err := conn.Write([]byte(text)); err != nil {
		return err
	}
	got := make([]byte, len(text))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if string(got) != text {
		return fmt.Errorf("got %q back", got)
	}
	return nil
}
