// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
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
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// toServer leads to a server's way from an address of its own, and counts the connections that
// were made over it.
type toServer struct {
	ln    net.Listener
	delay time.Duration // each read is held back so long
	dead  atomic.Bool   // it takes a connection, and nothing more comes
	made  atomic.Int32
}

func newToServer(t *testing.T, ip, target string, delay time.Duration) *toServer {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	r := &toServer{ln: ln, delay: delay}
	pass := func(dst, src net.Conn) {
		defer dst.Close()
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 && !r.dead.Load() {
				time.Sleep(r.delay)
				if _, err := dst.Write(buf[:n]); err != nil {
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
			r.made.Add(1)
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			go pass(s, c)
			go pass(c, s)
		}
	}()
	return r
}

// saidLog holds what is logged.
type saidLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *saidLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// count is how many lines have the words.
func (l *saidLog) count(words string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), words)
}

func (l *saidLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// waysOver is an engine connected over the first of a server's ways, each of which leads
// there over a road.
type waysOver struct {
	e     *Engine
	roads []*toServer
	p     config.Profile
	mem   *store.Store
	log   *saidLog
	echo  string
}

func newWaysOver(t *testing.T, delays ...time.Duration) *waysOver {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundTLS, Listen: addr, Address: addr, Name: "novra.test", Forms: []string{config.FormWhole}}},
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
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	serving(t, srv)
	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	w := &waysOver{log: &saidLog{}}
	if w.p, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}
	first := w.p.Chains[0]
	w.p.Chains = nil
	for i, delay := range delays {
		r := newToServer(t, fmt.Sprintf("127.0.0.%d", i+2), addr, delay)
		w.roads = append(w.roads, r)
		var opts map[string]any
		if err := json.Unmarshal(first.Session.Options, &opts); err != nil {
			t.Fatal(err)
		}
		opts["server"] = r.ln.Addr().String()
		c, stage := first, *first.Session
		stage.Options, _ = json.Marshal(opts)
		c.Session = &stage
		w.p.Chains = append(w.p.Chains, c)
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	w.echo = echo.Addr().String()
	if w.mem, err = store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	w.e = New(Config{Registry: builtin.Registry(), Memory: w.mem, Network: func() string { return "wifi:home" }, Logger: slog.New(slog.NewTextHandler(w.log, &slog.HandlerOptions{Level: slog.LevelDebug}))})
	stopped := make(chan struct{})
	go func() { w.e.Run(ctx); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped })
	return w
}

// connect connects over the first way.
func (w *waysOver) connect(t *testing.T) {
	t.Helper()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{w.echo}
	settings.Discovery.Enabled = false
	settings.Ways = config.WaysSettings{Mode: config.WaysOne}
	if err := w.e.Connect(t.Context(), w.p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		st := w.e.Status()
		if st.State == StateConnected {
			break
		}
		if st.State == StateFailed || time.Now().After(end) {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
	}
	if i := w.on(); i != 0 {
		t.Fatalf("connected over way %d, not the first", i)
	}
}

// on is which way of the profile the session is on.
func (w *waysOver) on() int {
	look := make(chan lookReply, 1)
	if w.e.send(context.Background(), command{look: look}) != nil {
		return -1
	}
	return (<-look).index
}

// until waits for what is to be, and fails the test where it is not in time.
func until(t *testing.T, within time.Duration, what string, is func() bool) {
	t.Helper()
	for end := time.Now().Add(within); !is(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: not in %v", what, within)
		}
	}
}

func measureSoon(t *testing.T) {
	first, look, slow, again, spaced, build, stalled, every := bestFirst, bestLook, bestSlow, bestAgain, bestSpaced, bestBuild, bestStalled, bestEvery
	t.Cleanup(func() {
		setKnobs(func() {
			bestFirst, bestLook, bestSlow, bestAgain, bestSpaced, bestBuild, bestStalled, bestEvery = first, look, slow, again, spaced, build, stalled, every
		})
	})
	setKnobs(func() {
		bestFirst, bestLook, bestSlow, bestAgain, bestSpaced = 300*time.Millisecond, 100*time.Millisecond, 30*time.Millisecond, 300*time.Millisecond, 200*time.Millisecond
		bestBuild, bestStalled = 2*time.Second, 2*time.Second
	})
}

// While the ways are measured, the first that carries and is quicker by enough than the one
// in use is taken, and those after it are not measured.
func TestTheFirstBetterWayIsTaken(t *testing.T) {
	measureSoon(t)
	w := newWaysOver(t, 40*time.Millisecond, 45*time.Millisecond, 0, 0, 0)
	w.connect(t)
	until(t, 30*time.Second, "the session on the first quick way", func() bool { return w.on() == 2 })
	time.Sleep(time.Second)
	for i, r := range w.roads {
		n := r.made.Load()
		if i >= 3 && n > 0 {
			t.Errorf("way %d was measured, though one before it had been taken: %d connections", i, n)
		}
		if i < 3 && n == 0 {
			t.Errorf("way %d was not measured", i)
		}
	}
	if got := w.mem.Recall(w.p.ID, "wifi:home"); got != w.p.Chains[2].Digest() {
		t.Error("the way that was taken is not remembered")
	}
	if t.Failed() {
		t.Log(w.log)
	}
}

// Where the line stalls while the ways are measured, that stops; it goes on once the line
// has not for a while, long before it would begin again, and with those that were not
// measured yet.
func TestMeasuringStopsWhereTheLineStalls(t *testing.T) {
	measureSoon(t)
	setKnobs(func() { bestStalled = 5 * time.Second })
	w := newWaysOver(t, 40*time.Millisecond, 0, 0)
	w.roads[1].dead.Store(true)
	w.connect(t)
	until(t, 20*time.Second, "the second way is measured", func() bool { return w.roads[1].made.Load() > 0 })
	w.e.stalledAt.Store(time.Now().UnixNano()) // as keepWays does
	stalled := time.Now()
	until(t, 30*time.Second, "the third way is measured", func() bool { return w.roads[2].made.Load() > 0 })
	if d := time.Since(stalled); d < knob(&bestStalled) {
		t.Errorf("the third way was measured %v after the line stalled", d)
	}
	before := w.roads[1].made.Load()
	until(t, 20*time.Second, "the session on the third way", func() bool { return w.on() == 2 })
	if n := w.roads[1].made.Load(); n != before || n > 2 {
		t.Errorf("the second way, which did not answer, was measured again: %d connections", n)
	}
	if t.Failed() {
		t.Log(w.log)
	}
}

// Where the session went to another way while they are measured, that stops too: what was
// measured was measured against the one before.
func TestMeasuringStopsWhereTheSessionMoves(t *testing.T) {
	measureSoon(t)
	setKnobs(func() { bestAgain = time.Minute })
	w := newWaysOver(t, 40*time.Millisecond, 0, 0)
	w.roads[1].dead.Store(true)
	w.connect(t)
	until(t, 20*time.Second, "the second way is measured", func() bool { return w.roads[1].made.Load() > 0 })
	w.e.forcedAt.Store(time.Now().UnixNano()) // as leaving a way does
	time.Sleep(4 * time.Second)
	if n := w.roads[2].made.Load(); n > 0 {
		t.Errorf("the third way was measured all the same: %d connections", n)
	}
	if t.Failed() {
		t.Log(w.log)
	}
}
