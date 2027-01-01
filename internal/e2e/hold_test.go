// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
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

// fadingWay passes TCP connections on to target, each for life after it
// began; after that it drops what the connection carries, both ways,
// without a word: as a network that lets a way to a server be made, and
// then stops carrying it. life 0 passes everything.
type fadingWay struct {
	ln   net.Listener
	life time.Duration
	made atomic.Int64
}

func newFadingWay(t *testing.T, listen, target string, life time.Duration) *fadingWay {
	t.Helper()
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		t.Fatal(err)
	}
	w := &fadingWay{ln: ln, life: life}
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
			began := time.Now()
			pass := func(a, b net.Conn) {
				buf := make([]byte, 32<<10)
				for {
					n, err := a.Read(buf)
					if err != nil {
						if w.life == 0 || time.Since(began) < w.life {
							b.Close()
						}
						return
					}
					if w.life > 0 && time.Since(began) >= w.life {
						continue
					}
					b.Write(buf[:n])
				}
			}
			go pass(c, s)
			go pass(s, c)
		}
	}()
	return w
}

func (w *fadingWay) addr() string { return w.ln.Addr().String() }

// holdBench is a server with a TLS and an XHTTP way, reached through ways
// at 127.0.0.1 whose connections fade after a second and a half, and the
// TLS way once more at another address, 127.0.0.2, whose connections
// fade after other (0: they hold); and the engine connected to it.
type holdBench struct {
	eng           *engine.Engine
	fading, xhttp *fadingWay
	other         *fadingWay
	echo, socks   string
}

func newHoldBench(t *testing.T, ctx context.Context, ways config.WaysSettings, fades, other time.Duration) *holdBench {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, xPort := loopbackPort(t), loopbackPort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
			{Type: server.InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Address: fmt.Sprintf("127.0.0.1:%d", xPort), Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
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
	t.Cleanup(func() { stop(); <-done })
	serving(t, s)
	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Chains) != 2 {
		t.Fatalf("the link's ways: %v", p.Chains)
	}
	b := &holdBench{
		fading: newFadingWay(t, "127.0.0.1:0", fmt.Sprintf("127.0.0.1:%d", tlsPort), fades),
		echo:   echoServer(t),
	}
	b.xhttp = newFadingWay(t, "127.0.0.1:0", fmt.Sprintf("127.0.0.1:%d", xPort), fades)
	b.other = newFadingWay(t, "127.0.0.2:0", fmt.Sprintf("127.0.0.1:%d", tlsPort), other)
	through := func(c config.Chain, addr string) config.Chain {
		var opts map[string]any
		if err := json.Unmarshal(c.Session.Options, &opts); err != nil {
			t.Fatal(err)
		}
		opts["server"] = addr
		stage := *c.Session
		stage.Options, _ = json.Marshal(opts)
		c.Session = &stage
		return c
	}
	p.Chains = []config.Chain{through(p.Chains[0], b.fading.addr()), through(p.Chains[1], b.xhttp.addr()), through(p.Chains[0], b.other.addr())}

	b.eng = engine.New(engine.Config{Registry: builtin.Registry(), Logger: e2eLogger(), Network: func() string { return "test" }})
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
	b.socks = waitConnected(t, ctx, b.eng, "").SOCKS5
	return b
}

// ask makes a connection through the tunnel, as an application does, and
// says whether its few bytes came back within 5 s.
func (b *holdBench) ask() bool {
	conn, err := net.DialTimeout("tcp", b.socks, time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	dst, _ := transport.ParseAddress(b.echo)
	if socks5.Connect(conn, dst) != nil {
		return false
	}
	msg := make([]byte, 200)
	if _, err := conn.Write(msg); err != nil {
		return false
	}
	_, err = io.ReadFull(conn, msg)
	return err == nil
}

// askFor asks every 300 ms for d, and returns how many were answered of
// how many.
func (b *holdBench) askFor(d time.Duration) (answered, asked int) {
	var n, ok atomic.Int64
	var wg sync.WaitGroup
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.Add(1)
			if b.ask() {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	return int(ok.Load()), int(n.Load())
}

// waitSteadiness waits for the engine to say as much of its ways.
func waitSteadiness(t *testing.T, eng *engine.Engine, want string, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for eng.Status().Steadiness != want {
		if time.Now().After(deadline) {
			st := eng.Status()
			t.Fatalf("the engine does not say %q of its ways in %v: %q (%s, %s)", want, within, st.Steadiness, st.StateName, st.Chain)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Where a network stops the ways to an address a second and a half after
// each is made, whatever they speak, the session goes over short connections
// there, each going silent in turn, while a way to another address is made
// beside it. That one holds: once it has for twenty seconds, its kind having been
// stopped within seconds just before, it has the session, and the faded address
// is left alone: what is asked through the tunnel is answered all along.
func TestWaysThatDoNotHoldAreLeft(t *testing.T) {
	for _, tc := range []struct {
		name string
		ways config.WaysSettings
	}{
		{"a way kept ready", config.WaysSettings{}},
		{"one way, one connection", config.WaysSettings{Mode: config.WaysOne, Lanes: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			b := newHoldBench(t, ctx, tc.ways, 1500*time.Millisecond, 0)
			start := time.Now()
			go b.askFor(60 * time.Second) // an application keeps asking
			faded := func() int64 { return b.fading.made.Load() + b.xhttp.made.Load() }
			for before := faded(); ; before = faded() {
				time.Sleep(5 * time.Second)
				if faded()-before <= 1 && b.other.made.Load() > 0 && b.ask() {
					break
				}
				if time.Since(start) > 60*time.Second {
					st := b.eng.Status()
					t.Fatalf("not on the way to the other address in 60 s: %s over %s, %d connections to it", st.StateName, st.Chain, b.other.made.Load())
				}
			}
			t.Logf("left the faded address alone %v after connecting, %d connections having been made to it", time.Since(start).Round(100*time.Millisecond)-5*time.Second, faded())
			before := faded()
			answered, asked := b.askFor(15 * time.Second)
			if answered < asked*9/10 {
				t.Errorf("%d of %d asked were answered after the move", answered, asked)
			}
			if made := faded() - before; made > 2 {
				t.Errorf("%d more connections were made to the faded address after the move", made)
			}
			if st := b.eng.Status(); st.State != engine.StateConnected {
				t.Errorf("the engine is %s", st.StateName)
			}
		})
	}
}

// Where every address's ways fade, and too soon for short connections to be of
// use, each way has them tried, and once more soon; then the engine says that the
// ways do not hold, and stays where it is, making a connection only as the one
// before is lost, with an application asking all along.
func TestWaysThatNeverHold(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	b := newHoldBench(t, ctx, config.WaysSettings{Mode: config.WaysOne, Lanes: 1}, 300*time.Millisecond, 300*time.Millisecond)
	all := func() int64 { return b.fading.made.Load() + b.xhttp.made.Load() + b.other.made.Load() }
	start, worse := time.Now(), 0
	for few := 0; few < 2; {
		before := all()
		answered, asked := b.askFor(10 * time.Second)
		made, st := all()-before, b.eng.Status()
		t.Logf("after %v: %d connections in 10 s, %d of %d answered, %q", time.Since(start).Round(time.Second), made, answered, asked, st.Steadiness)
		if few++; made > 6 || st.Steadiness != engine.SteadyNot {
			few = 0
		}
		// A machine that does much else has every connection end before it was of use for a while:
		// once in a run, and half are answered then.
		if answered < asked*9/10 {
			if worse++; worse > 1 || answered < asked/2 {
				t.Errorf("%d of %d answered", answered, asked)
			}
		}
		if few == 0 && time.Since(start) > 150*time.Second {
			t.Fatal("it does not come to rest")
		}
	}
}
