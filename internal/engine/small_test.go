// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// stingyWay passes a TCP way to the server, letting through, of each
// connection, the first after bytes from the server and nothing more, the
// connection kept up; after 0, all of them.
type stingyWay struct {
	ln    net.Listener
	after atomic.Int64
	made  atomic.Int64
	// paused: nothing goes through either way meanwhile.
	paused atomic.Bool
}

// wait holds while the way is paused.
func (w *stingyWay) wait() {
	for w.paused.Load() {
		time.Sleep(20 * time.Millisecond)
	}
}

func newStingyWay(t *testing.T, target string, after int64) *stingyWay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &stingyWay{ln: ln}
	w.after.Store(after)
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
	})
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
			mu.Lock()
			conns = append(conns, c, s)
			mu.Unlock()
			w.made.Add(1)
			after := w.after.Load()
			go func() {
				defer s.Close()
				buf := make([]byte, 16<<10)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					w.wait()
					if _, err := s.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer c.Close()
				buf := make([]byte, 16<<10)
				var sent int64
				for {
					n, err := s.Read(buf)
					if err != nil {
						return
					}
					w.wait()
					k := int64(n)
					if after > 0 {
						k = max(0, min(k, after-sent))
					}
					if k > 0 {
						if _, err := c.Write(buf[:k]); err != nil {
							return
						}
					}
					sent += int64(n)
				}
			}()
		}
	}()
	return w
}

// On DNS, a kind that carried little on the network is tried again, after
// a while, on its own: where it still goes silent after 40 KiB, the way
// over DNS keeps the session all along, and what is asked is answered;
// where it carries again, 64 KiB having come through it, it takes the
// session.
func TestALittleKindIsTriedAgain(t *testing.T) {
	retry, first, off, most, look := smallRetry, bestFirst, bestOffDNS, bestDNSMax, bestLook
	t.Cleanup(func() { smallRetry, bestFirst, bestOffDNS, bestDNSMax, bestLook = retry, first, off, most, look })
	smallRetry, bestFirst, bestOffDNS, bestDNSMax, bestLook = 0, 3*time.Second, 5*time.Second, 5*time.Second, 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	dnsPort, xPort := freePort(t), freePort(t)
	dnsAt := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundDNS, Listen: dnsAt, Zone: "t.example.com", Resolvers: []string{dnsAt}},
			{Type: server.InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Address: fmt.Sprintf("127.0.0.1:%d", xPort), Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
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
	stingy := newStingyWay(t, fmt.Sprintf("127.0.0.1:%d", xPort), 40<<10)
	var x, dns int = -1, -1
	for i, c := range p.Chains {
		switch {
		case c.OverDNS():
			dns = i
		case c.Session != nil && c.Session.Type == "xhttp":
			x = i
			var opts map[string]any
			json.Unmarshal(c.Session.Options, &opts)
			opts["server"] = stingy.ln.Addr().String()
			st := *c.Session
			st.Options, _ = json.Marshal(opts)
			p.Chains[i].Session = &st
		}
	}
	if x < 0 || dns < 0 {
		t.Fatalf("the link's ways: %v", p.Chains)
	}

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

	const network = "wifi:cafe"
	cfg := Config{Registry: builtin.Registry(), Network: func() string { return network }}
	if path := os.Getenv("NOVRA_TEST_LOG_FILE"); path != "" {
		out, err := os.Create(path)
		if err == nil {
			defer out.Close()
			cfg.Logger = slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}
	}
	e := New(cfg)
	// What the ways did here: the way over DNS carried; XHTTP carried
	// little.
	before := time.Now()
	e.noteCarried(network, p.Chains[dns], true, before.Add(-time.Hour))
	e.noteCarried(network, p.Chains[x], false, before.Add(-time.Minute))
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { e.Run(ectx); close(stopped) }()
	defer func() { stopEngine(); <-stopped }()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo.Addr().String()}
	settings.Discovery.Enabled = false
	if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	var st Status
	for st = e.Status(); st.State != StateConnected; st = e.Status() {
		if st.State == StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(st.Chain, "dns") {
		t.Fatalf("connected over %s, not DNS, though XHTTP carried little here", st.Chain)
	}

	// What an application asks, all along: an echo of 200 bytes every
	// 300 ms.
	var asked, answered atomic.Int64
	var offDNS atomic.Bool
	lctx, stopLoad := context.WithCancel(ctx)
	defer stopLoad()
	go func() {
		for lctx.Err() == nil {
			go func() {
				asked.Add(1)
				conn, err := net.DialTimeout("tcp", st.SOCKS5, time.Second)
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				to, _ := transport.ParseAddress(echo.Addr().String())
				if socks5.Connect(conn, to) != nil {
					return
				}
				msg := make([]byte, 200)
				conn.Write(msg)
				if _, err := io.ReadFull(conn, msg); err == nil {
					answered.Add(1)
				}
			}()
			time.Sleep(300 * time.Millisecond)
		}
	}()

	// XHTTP is tried beside DNS, carries 40 KiB, and goes silent: DNS
	// keeps the session, and it is noted again as one that carries
	// little.
	deadline := time.Now().Add(90 * time.Second)
	for e.tally(network, p.Chains[x], time.Now()).Small.Before(before) {
		if now := e.Status(); !strings.Contains(now.Chain, "dns") {
			offDNS.Store(true)
		}
		if time.Now().After(deadline) {
			t.Fatalf("XHTTP was not tried again and found to carry little still (%d connections to it)", stingy.made.Load())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if offDNS.Load() {
		t.Errorf("the session left DNS for the kind that carries little")
	}
	if a, n := answered.Load(), asked.Load(); float64(a) < 0.95*float64(n) {
		t.Errorf("while XHTTP was tried, %d of %d asked were answered", a, n)
	}
	t.Logf("tried on its own: %d connections to XHTTP, %d of %d asked answered", stingy.made.Load(), answered.Load(), asked.Load())

	// Now XHTTP carries: it takes the session.
	stingy.after.Store(0)
	deadline = time.Now().Add(90 * time.Second)
	for !strings.Contains(e.Status().Chain, "xhttp") {
		if time.Now().After(deadline) {
			t.Fatalf("XHTTP, carrying again, did not take the session: on %s", e.Status().Chain)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if tl := e.tally(network, p.Chains[x], time.Now()); !tl.Big.After(tl.Small) {
		t.Errorf("XHTTP took the session without having carried enough: %+v", tl)
	}
}

// quietPath passes datagrams to target, and none while silent.
type quietPath struct {
	front  *net.UDPConn
	silent atomic.Bool
}

func newQuietPath(t *testing.T, target string) *quietPath {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	to, _ := net.ResolveUDPAddr("udp", target)
	p := &quietPath{front: front}
	var mu sync.Mutex
	backs := map[string]*net.UDPConn{}
	t.Cleanup(func() {
		front.Close()
		mu.Lock()
		for _, b := range backs {
			b.Close()
		}
		mu.Unlock()
	})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, client, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			if p.silent.Load() {
				continue
			}
			mu.Lock()
			b := backs[client.String()]
			if b == nil {
				b, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					mu.Unlock()
					continue
				}
				backs[client.String()] = b
				go func() {
					rb := make([]byte, 4096)
					for {
						n, _, err := b.ReadFrom(rb)
						if err != nil {
							return
						}
						if !p.silent.Load() {
							front.WriteTo(rb[:n], client)
						}
					}
				}()
			}
			mu.Unlock()
			b.WriteTo(buf[:n], to)
		}
	}()
	return p
}

// Where the whole line stalls, the way in use and the way over DNS silent
// together, the kind in use is not counted as one that carries little: it
// carries the session again once the line does.
func TestALineStallIsNotCountedAgainstAKind(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	dnsPort, xPort := freePort(t), freePort(t)
	dnsAt := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	quiet := newQuietPath(t, dnsAt)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundDNS, Listen: dnsAt, Zone: "t.example.com", Resolvers: []string{quiet.front.LocalAddr().String()}},
			{Type: server.InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Address: fmt.Sprintf("127.0.0.1:%d", xPort), Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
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
	way := newStingyWay(t, fmt.Sprintf("127.0.0.1:%d", xPort), 0)
	var x, dns int = -1, -1
	for i, c := range p.Chains {
		switch {
		case c.OverDNS():
			dns = i
		case c.Session != nil && c.Session.Type == "xhttp":
			x = i
			var opts map[string]any
			json.Unmarshal(c.Session.Options, &opts)
			opts["server"] = way.ln.Addr().String()
			st := *c.Session
			st.Options, _ = json.Marshal(opts)
			p.Chains[i].Session = &st
		}
	}
	if x < 0 || dns < 0 {
		t.Fatalf("the link's ways: %v", p.Chains)
	}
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
	const network = "wifi:cafe"
	cfg := Config{Registry: builtin.Registry(), Network: func() string { return network }}
	if path := os.Getenv("NOVRA_TEST_LOG_FILE"); path != "" {
		out, err := os.Create(path)
		if err == nil {
			defer out.Close()
			cfg.Logger = slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}
	}
	e := New(cfg)
	e.noteCarried(network, p.Chains[dns], true, time.Now().Add(-time.Hour))
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { e.Run(ectx); close(stopped) }()
	defer func() { stopEngine(); <-stopped }()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo.Addr().String()}
	settings.Discovery.Enabled = false
	if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for st := e.Status(); st.State != StateConnected || !strings.Contains(st.Chain, "xhttp"); st = e.Status() {
		if st.State == StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	socks := e.Status().SOCKS5
	lctx, stopLoad := context.WithCancel(ctx)
	defer stopLoad()
	go func() {
		for lctx.Err() == nil {
			go func() {
				conn, err := net.DialTimeout("tcp", socks, time.Second)
				if err != nil {
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				to, _ := transport.ParseAddress(echo.Addr().String())
				if socks5.Connect(conn, to) == nil {
					msg := make([]byte, 200)
					conn.Write(msg)
					io.ReadFull(conn, msg)
				}
			}()
			time.Sleep(300 * time.Millisecond)
		}
	}()
	time.Sleep(5 * time.Second)

	// The line stalls: both ways silent, 40 s.
	way.paused.Store(true)
	quiet.silent.Store(true)
	time.Sleep(40 * time.Second)
	way.paused.Store(false)
	quiet.silent.Store(false)
	deadline := time.Now().Add(90 * time.Second)
	for !strings.Contains(e.Status().Chain, "xhttp") || e.Status().State != StateConnected {
		if time.Now().After(deadline) {
			t.Fatalf("the session is not back on XHTTP after the line stalled: %s %s", e.Status().StateName, e.Status().Chain)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if little, _ := e.carriesLittle(network, p.Chains, p.Chains[x], time.Now()); little {
		t.Errorf("a stall of the whole line was counted against XHTTP: %+v", e.tally(network, p.Chains[x], time.Now()))
	}
}
