// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// cutWay is a way to the server that can be cut: a TCP relay whose
// connections are closed by cut, and which turns everyone away while shut.
type cutWay struct {
	ln     net.Listener
	target string

	mu    sync.Mutex
	conns []net.Conn
	shut  bool
	made  int
}

func newCutWay(t *testing.T, target string) *cutWay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &cutWay{ln: ln, target: target}
	t.Cleanup(func() { ln.Close(); w.cut() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			w.mu.Lock()
			shut := w.shut
			if !shut {
				w.made++
			}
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

func (w *cutWay) addr() string { return w.ln.Addr().String() }

func (w *cutWay) cut() {
	w.mu.Lock()
	conns := w.conns
	w.conns = nil
	w.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (w *cutWay) setShut(shut bool) {
	w.mu.Lock()
	w.shut = shut
	w.mu.Unlock()
	if shut {
		w.cut()
	}
}

func (w *cutWay) connections() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.made
}

type testServer struct {
	addr     string
	public   []byte
	sessions *Sessions
}

// startEchoServer runs sessions over TCP, every stream echoing its input.
// With resume false it is a server from before sessions could move.
func startEchoServer(t *testing.T, resume bool) testServer {
	t.Helper()
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{PrivateKey: priv, Logger: testLogger()}
	if resume {
		cfg.Sessions = NewSessions()
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	t.Cleanup(func() { cancel(); ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				sec, err := Handshake(c, cfg)
				if err != nil {
					return
				}
				Run(ctx, sec, cfg, func(_ context.Context, s net.Conn) { io.Copy(s, s) })
			}()
		}
	}()
	return testServer{addr: ln.Addr().String(), public: pub, sessions: cfg.Sessions}
}

func testLogger() *slog.Logger {
	if os.Getenv("NOVRA_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.DiscardHandler)
}

// newTestTunnel is a client stage's tunnel to srv over the TCP address of
// a way, for the user with the given key.
func newTestTunnel(t *testing.T, way string, ks keys, keep *transport.Keeper) *tunnel {
	t.Helper()
	tn := &tunnel{}
	tn.setup(func(ctx context.Context) (*leg, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", way)
		if err != nil {
			return nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			c.SetDeadline(dl)
		}
		secure, resume, err := ks.secure(c)
		c.SetDeadline(time.Time{})
		if err != nil {
			c.Close()
			return nil, err
		}
		return &leg{conn: secure, raw: c, resume: resume, close: func() { c.Close() }}, nil
	}, keep, ks, testLogger())
	t.Cleanup(func() { tn.Close() })
	return tn
}

func (t *tunnel) current() *clientSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.cur
}

func userKeys(t *testing.T, server []byte) keys {
	t.Helper()
	priv, _, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return keys{server: server, user: priv}
}

// transfer sends size random bytes up a stream, a chunk every pace, and
// reads them back, while during runs beside it; it fails if what comes
// back differs, or if during was not over before the last byte was sent
// (nothing would have been on its way across what it did).
func transfer(t *testing.T, stream net.Conn, size int, pace time.Duration, during func()) {
	t.Helper()
	data := make([]byte, size)
	rand.Read(data)
	type result struct {
		at  time.Time
		err error
	}
	sent := make(chan result, 1)
	go func() {
		for p := data; len(p) > 0; {
			n := min(len(p), 32<<10)
			if _, err := stream.Write(p[:n]); err != nil {
				sent <- result{err: err}
				return
			}
			p = p[n:]
			time.Sleep(pace)
		}
		sent <- result{at: time.Now()}
	}()
	over := make(chan time.Time, 1)
	go func() {
		if during != nil {
			during()
		}
		over <- time.Now()
	}()
	stream.SetReadDeadline(time.Now().Add(60 * time.Second))
	got := make([]byte, size)
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatalf("reading back: %v", err)
	}
	r := <-sent
	if r.err != nil {
		t.Fatalf("sending: %v", r.err)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("what came back is not what was sent")
	}
	if during != nil {
		if at := <-over; at.After(r.at) {
			t.Errorf("what ran beside the transfer ended %v after the last byte was sent", at.Sub(r.at))
		}
	}
}

// A session whose way is cut, again and again, comes back over the same
// way, and a stream open across the cuts carries every byte, once.
func TestSessionComesBack(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), nil)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if tn.current().d == nil {
		t.Fatal("the session cannot move")
	}
	transfer(t, stream, 8<<20, 4*time.Millisecond, func() {
		for range 3 {
			time.Sleep(200 * time.Millisecond)
			w.cut()
		}
	})
	if n := w.connections(); n < 4 {
		t.Errorf("%d connections over the way; the session did not come back after each cut", n)
	}
	if n := srv.sessions.Len(); n != 1 {
		t.Errorf("the server has %d sessions, want the one", n)
	}
}

// When a way is shut for good, the session is left in the keeper with its
// chain, and the next way takes it up: the stream open on it goes on.
func TestSessionMovesToAnotherWay(t *testing.T) {
	srv := startEchoServer(t, true)
	first, second := newCutWay(t, srv.addr), newCutWay(t, srv.addr)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	defer keep.Close()

	a := newTestTunnel(t, first.addr(), ks, keep)
	if err := a.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.Inherit(context.Background()) // chosen: nothing to take over yet
	stream, err := a.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	trouble := a.Trouble()

	saved := troubleAfter
	troubleAfter = 100 * time.Millisecond
	defer func() { troubleAfter = saved }()
	id := a.current().id
	transfer(t, stream, 8<<20, 4*time.Millisecond, func() {
		time.Sleep(300 * time.Millisecond)
		first.setShut(true)
		select {
		case <-trouble:
		case <-time.After(10 * time.Second):
			t.Error("the stage did not say its way was lost")
		}
		a.Close() // the engine gives the chain up...
		b := newTestTunnel(t, second.addr(), ks, keep)
		if err := b.Warm(context.Background()); err != nil { // ...tries another...
			t.Error(err)
			return
		}
		b.Inherit(context.Background()) // ...and chooses it.
		if cs := b.current(); cs == nil || cs.d == nil || cs.id != id {
			t.Error("the next way did not take the session up")
		}
	})
	if second.connections() < 2 {
		t.Errorf("%d connections over the second way, want the one tried and the one taking over", second.connections())
	}
	if n := srv.sessions.Len(); n != 1 {
		t.Errorf("the server has %d sessions, want the one moved (the tried one ends)", n)
	}
}

// A server that no longer has the session (it waited too long) says so,
// and the client starts anew: the streams of the old session end, new
// ones work.
func TestSessionGone(t *testing.T) {
	saved := serverDurable
	serverDurable.linger = 200 * time.Millisecond
	defer func() { serverDurable = saved }()

	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), nil)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	w.setShut(true)
	time.Sleep(600 * time.Millisecond) // the server forgets it meanwhile
	w.setShut(false)
	stream.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := stream.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stream of a session the server forgot goes on")
	}
	again, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	transfer(t, again, 64<<10, 0, nil)
}

// A server from before sessions could move gets the session as it was:
// smux over the way itself.
func TestSessionToAnOlderServer(t *testing.T) {
	srv := startEchoServer(t, false)
	tn := newTestTunnel(t, srv.addr, userKeys(t, srv.public), nil)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if tn.current().d != nil {
		t.Error("a session that can move, with a server that cannot")
	}
	transfer(t, stream, 256<<10, 0, nil)
}

// A link made before users existed (no user key) cannot ask to move.
func TestSessionWithoutAUserKey(t *testing.T) {
	srv := startEchoServer(t, true)
	tn := newTestTunnel(t, srv.addr, keys{server: srv.public}, nil)
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if tn.current().d != nil {
		t.Error("a session without a user key can move")
	}
	transfer(t, stream, 64<<10, 0, nil)
}

// A chain closed without being chosen leaves nothing in the keeper; nor
// does the engine's disconnect leave anything behind.
func TestSessionLeftOnlyByTheChosen(t *testing.T) {
	srv := startEchoServer(t, true)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	tried := newTestTunnel(t, srv.addr, ks, keep)
	if err := tried.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	tried.Close()
	if keep.Take(ks.id()) != nil {
		t.Error("a chain that was only tried left its session")
	}
	chosen := newTestTunnel(t, srv.addr, ks, keep)
	if err := chosen.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	chosen.Inherit(context.Background())
	chosen.Close()
	keep.Close()
	deadline := time.Now().Add(5 * time.Second)
	for srv.sessions.Len() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := srv.sessions.Len(); n != 0 {
		t.Errorf("the server still has %d sessions after the client stopped", n)
	}
}
