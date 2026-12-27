// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// stuckLine is a line to a server's ways, over TCP and UDP. From when it goes
// dark nothing is taken of the connections there were, or brought on them, for
// good, and those made meanwhile wait. Then, short, each is let through for a
// few tens of kilobytes from the client, and stopped as they were. Nothing is
// ever closed for it.
type stuckLine struct {
	state atomic.Int32
	over  chan struct{}
	up    atomic.Int64 // bytes a second from the client, at the most; 0, as fast as it goes
}

const (
	lineGood int32 = iota
	lineDark
	lineShort
)

// lit waits while the line is dark.
func (l *stuckLine) lit() {
	for l.state.Load() == lineDark {
		select {
		case <-l.over:
			return
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func newStuckLine(t *testing.T) *stuckLine {
	l := &stuckLine{over: make(chan struct{})}
	t.Cleanup(func() { close(l.over) })
	return l
}

// flow is one connection, or one client's datagrams.
type flow struct {
	l    *stuckLine
	dead atomic.Bool
	left atomic.Int64 // from the client, once the line is stuck
	old  bool         // made while the line was good
}

func (l *stuckLine) flow() *flow {
	f := &flow{l: l, old: l.state.Load() == lineGood}
	f.left.Store(int64(40+rand.IntN(40)) << 10)
	return f
}

// takes reports whether n bytes more go through, from the client or to it.
func (f *flow) takes(n int, up bool) bool {
	if f.dead.Load() {
		return false
	}
	switch f.l.state.Load() {
	case lineDark:
		f.dead.Store(true)
		return false
	case lineShort:
		if f.old || up && f.left.Add(-int64(n)) < 0 {
			f.dead.Store(true)
			return false
		}
	}
	return true
}

// through opens a way to target over the line, and returns its address.
func (l *stuckLine) through(t *testing.T, target string) string {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", loopbackPort(t))
	ln, err := (&net.ListenConfig{Control: testpeer.SmallPieces}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); pc.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.(*net.TCPConn).SetReadBuffer(16 << 10)
			go l.tcp(c, target)
		}
	}()
	go l.udp(pc, target)
	return addr
}

func (l *stuckLine) tcp(c net.Conn, target string) {
	l.lit()
	f := l.flow()
	d, err := net.Dial("tcp", target)
	if err != nil {
		c.Close()
		return
	}
	go func() { <-l.over; c.Close(); d.Close() }()
	pass := func(to, from net.Conn, up bool) {
		buf := make([]byte, 4<<10)
		for {
			if f.dead.Load() {
				return // unread, and not closed: it is not told
			}
			n, err := from.Read(buf)
			if n > 0 && !f.takes(n, up) {
				return
			}
			if rate := l.up.Load(); up && rate > 0 {
				time.Sleep(time.Duration(n) * time.Second / time.Duration(rate))
			}
			if _, werr := to.Write(buf[:n]); err != nil || werr != nil {
				to.Close()
				return
			}
		}
	}
	go pass(d, c, true)
	go pass(c, d, false)
}

func (l *stuckLine) udp(pc net.PacketConn, target string) {
	type client struct {
		d net.Conn
		f *flow
	}
	clients := map[string]client{}
	defer func() {
		for _, c := range clients {
			c.d.Close()
		}
	}()
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		c, ok := clients[from.String()]
		if !ok {
			if l.state.Load() == lineDark {
				continue
			}
			d, err := net.Dial("udp", target)
			if err != nil {
				continue
			}
			c = client{d, l.flow()}
			clients[from.String()] = c
			go func() {
				b := make([]byte, 64<<10)
				for {
					n, err := d.Read(b)
					if err != nil {
						return
					}
					if c.f.takes(n, false) {
						pc.WriteTo(b[:n], from)
					}
				}
			}()
		}
		if c.f.takes(n, true) {
			if rate := l.up.Load(); rate > 0 {
				time.Sleep(time.Duration(n) * time.Second / time.Duration(rate))
			}
			c.d.Write(buf[:n])
		}
	}
}

// stuckBench is a server with a way of each kind, each reached over the line,
// and the engine connected to it.
type stuckBench struct {
	holdBench
	line  *stuckLine
	sink  string
	got   *atomic.Int64
	ways  []string
	tries *longestTries
	said  *saidLog
}

// longestTries notes how long the engine tried each chain, the longest at a
// time.
type longestTries struct {
	mu   sync.Mutex
	now  map[string]time.Time
	most map[string]time.Duration
}

func (l *longestTries) look(trying []string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c := range l.now {
		if !slices.Contains(trying, c) {
			delete(l.now, c)
		}
	}
	for _, c := range trying {
		if l.now[c].IsZero() {
			l.now[c] = now
		}
		l.most[c] = max(l.most[c], now.Sub(l.now[c]))
	}
}

func (l *longestTries) longest() (chain string, took time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for c, d := range l.most {
		if d > took {
			chain, took = c, d
		}
	}
	return chain, took
}

// newStuckBench is a bench with the ways alone whose sessions are of a kind in
// only, or all of them.
func newStuckBench(t *testing.T, ctx context.Context, only ...string) *stuckBench {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	at := func() string { return fmt.Sprintf("127.0.0.1:%d", loopbackPort(t)) }
	cdnAt, xAt, tlsAt, sshAt, scrambledAt, quicAt, rtcAt := at(), at(), at(), at(), at(), at(), at()
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundCDN, Listen: cdnAt, Host: "ws.example.com", Path: "/a-secret-path", Forms: []string{config.FormWhole}},
			{Type: server.InboundSSH, Listen: sshAt, Address: "127.0.0.1", User: "ops", Secret: "a-long-enough-secret"},
			{Type: server.InboundXHTTP, Listen: xAt, Host: "x.example.com", Path: "/another-secret", Forms: []string{config.FormWhole}},
			{Type: server.InboundTLS, Listen: tlsAt, Address: tlsAt, Name: "novra.test", Forms: []string{config.FormWhole}},
			{Type: server.InboundScrambled, Listen: scrambledAt, Address: scrambledAt, Secret: "a-secret-to-scramble-with"},
			{Type: server.InboundQUIC, Listen: quicAt, Address: quicAt, Name: "quic.novra.test"},
			{Type: server.InboundWebRTC, Listen: rtcAt, Address: "127.0.0.1", User: "abcd", Secret: "aLongEnoughIcePassword24"},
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
	// The CDN, for both names: one that goes over WebSocket, and one over
	// HTTP/2.
	edge := func(origin string, h2 bool) (addr, ca string) {
		e := httptest.NewUnstartedServer(httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: origin}))
		e.EnableHTTP2 = h2
		e.StartTLS()
		t.Cleanup(func() { e.CloseClientConnections(); e.Close() })
		return strings.TrimPrefix(e.URL, "https://"), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.Certificate().Raw}))
	}
	// The one that begins with what is written for the network is none here.
	p.Chains = slices.DeleteFunc(p.Chains, config.Chain.BeginsWithOwn)
	if len(p.Chains) != 7 {
		t.Fatalf("%d ways", len(p.Chains))
	}
	if len(only) > 0 {
		p.Chains = slices.DeleteFunc(p.Chains, func(c config.Chain) bool { return !slices.Contains(only, c.Session.Type) })
	}
	b := &stuckBench{line: newStuckLine(t), got: &atomic.Int64{}, tries: &longestTries{now: map[string]time.Time{}, most: map[string]time.Duration{}}, said: &saidLog{}}
	for i, c := range p.Chains {
		var o map[string]any
		if err := json.Unmarshal(c.Session.Options, &o); err != nil {
			t.Fatal(err)
		}
		target, _ := o["server"].(string)
		switch o["host"] {
		case "ws.example.com":
			target, o["ca"] = edge(cdnAt, false)
		case "x.example.com":
			target, o["ca"] = edge(xAt, true)
		}
		o["server"] = b.line.through(t, target)
		stage := *c.Session
		stage.Options, _ = json.Marshal(o)
		p.Chains[i].Session = &stage
		b.ways = append(b.ways, c.Stages())
	}

	// Where what is uploaded goes.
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
			go func() {
				defer c.Close()
				buf := make([]byte, 64<<10)
				for {
					n, err := c.Read(buf)
					b.got.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	b.sink, b.echo = ln.Addr().String(), echoServer(t)

	b.eng = engine.New(engine.Config{Registry: builtin.Registry(), Logger: b.said.logger(), Network: func() string { return "test" }})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.eng.Run(ectx); close(stopped) }()
	t.Cleanup(func() {
		stopEngine()
		select {
		case <-stopped:
		case <-time.After(10 * time.Second):
			t.Error("the engine did not stop within 10 s")
		}
	})
	go func() {
		for ectx.Err() == nil {
			b.tries.look(b.eng.Status().Trying, time.Now())
			time.Sleep(20 * time.Millisecond)
		}
	}()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{b.echo}
	settings.Discovery.Enabled = false
	if err := b.eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	b.socks = waitConnected(t, ctx, b.eng, "").SOCKS5
	return b
}

// upload sends n bytes through the tunnel, as an application does, over a few
// connections; what does not go through waits.
func (b *stuckBench) upload(t *testing.T, n int) {
	t.Helper()
	dst, _ := transport.ParseAddress(b.sink)
	const conns = 4
	for range conns {
		conn, err := net.Dial("tcp", b.socks)
		if err != nil {
			t.Fatal(err)
		}
		if err := socks5.Connect(conn, dst); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		go io.Copy(conn, io.LimitReader(zeros{}, int64(n/conns)))
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// Every connection stops amid an upload of 5 MB, whatever kind of way it is,
// and so does, once the engine connects again, each that it makes, a few tens
// of kilobytes later: no try lasts longer than its own time; the engine
// connects once the line is good again, and what is asked is answered; and
// while it is not, it is disconnected within 3 s of being told to.
func TestEveryConnectionStopsAmidAnUpload(t *testing.T) {
	if testing.Short() {
		t.Skip("takes minutes")
	}
	// What a try has: these connections are made at once, and then a stream
	// is to open within 15 s, with a few seconds to be told of it.
	const tryMost = 18 * time.Second
	begin := func(t *testing.T) *stuckBench {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		t.Cleanup(cancel)
		b := newStuckBench(t, ctx)
		b.line.up.Store(1 << 20)
		if !b.ask() {
			t.Fatal("nothing is answered though the engine is connected")
		}
		b.upload(t, 5<<20)
		for end := time.Now().Add(20 * time.Second); b.got.Load() < 1<<20 && time.Now().Before(end); {
			time.Sleep(20 * time.Millisecond)
		}
		if b.got.Load() < 1<<20 {
			t.Fatalf("%d KB of the upload came through in 20 s", b.got.Load()>>10)
		}
		b.line.state.Store(lineDark)
		dark := time.Now()
		for b.eng.Status().State == engine.StateConnected {
			if time.Since(dark) > 90*time.Second {
				t.Fatalf("connected still, 90 s after every connection stopped: %+v", b.eng.Status())
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Logf("the connection was found to be lost after %v", time.Since(dark).Round(100*time.Millisecond))
		b.line.state.Store(lineShort)
		return b
	}
	t.Run("the line is good again", func(t *testing.T) {
		t.Parallel()
		b := begin(t)
		time.Sleep(40 * time.Second)
		if c, took := b.tries.longest(); took > tryMost {
			t.Errorf("a try of %s lasted %v and more", c, took.Round(100*time.Millisecond))
		} else {
			t.Logf("the longest try, of %s, took %v", c, took.Round(100*time.Millisecond))
		}
		b.line.state.Store(lineGood)
		began := time.Now()
		for !b.ask() {
			if time.Since(began) > 40*time.Second {
				t.Fatalf("nothing is answered 40 s after the line is good again: %+v", b.eng.Status())
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Logf("answered %v after the line was good again, over %s", time.Since(began).Round(100*time.Millisecond), b.eng.Status().Chain)
	})
	for _, after := range []time.Duration{2 * time.Second, 12 * time.Second, 30 * time.Second} {
		t.Run(fmt.Sprintf("disconnected after %v", after), func(t *testing.T) {
			t.Parallel()
			b := begin(t)
			time.Sleep(after)
			state := b.eng.Status().StateName
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			began := time.Now()
			err := b.eng.Disconnect(ctx)
			took := time.Since(began)
			t.Logf("%s: disconnected in %v", state, took.Round(time.Millisecond))
			if err != nil || took > 3*time.Second {
				t.Errorf("%s: disconnected in %v, %v", state, took.Round(time.Millisecond), err)
			}
		})
	}
}
