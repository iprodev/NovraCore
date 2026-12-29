// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/wire"
)

// cutWay is a way to the server a censor can work on: a TCP relay whose
// connections can be cut, which can turn everyone away, or drop all it
// carries without a word.
type cutWay struct {
	ln     net.Listener
	target string

	mu      sync.Mutex
	conns   []net.Conn
	shut    bool
	made    int
	silent  atomic.Bool
	carried atomic.Int64
	open    atomic.Int32  // connections carried now
	delay   time.Duration // of what goes over it, each way
}

func newCutWay(t *testing.T, target string) *cutWay {
	t.Helper()
	return newFarWay(t, target, 0)
}

// newFarWay is newCutWay to a target further off than this machine.
func newFarWay(t *testing.T, target string, delay time.Duration) *cutWay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &cutWay{ln: ln, target: target, delay: delay}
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
			w.open.Add(1)
			var both sync.WaitGroup
			both.Add(2)
			go func() { w.pass(c, s); both.Done() }()
			go func() { w.pass(s, c); both.Done() }()
			go func() { both.Wait(); w.open.Add(-1) }()
		}
	}()
	return w
}

func (w *cutWay) pass(from, to net.Conn) {
	defer to.Close()
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		if err != nil {
			return
		}
		if w.silent.Load() {
			continue
		}
		w.carried.Add(int64(n))
		time.Sleep(w.delay)
		if _, err := to.Write(buf[:n]); err != nil {
			return
		}
	}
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
// With moving false it is a server from before sessions could move.
func startEchoServer(t *testing.T, moving bool) testServer {
	t.Helper()
	return startEchoServerWith(t, moving, nil)
}

// startEchoServerWith is startEchoServer whose configuration change makes
// first.
func startEchoServerWith(t *testing.T, moving bool, change func(*ServerConfig)) testServer {
	t.Helper()
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := ServerConfig{PrivateKey: priv, Logger: testLogger("server")}
	if moving {
		cfg.Sessions = NewSessions()
	}
	if change != nil {
		change(&cfg)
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

func testLogger(who string) *slog.Logger {
	if os.Getenv("NOVRA_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})).With("who", who)
	}
	return slog.New(slog.DiscardHandler)
}

// newTestTunnel is a client stage's tunnel to a server over the TCP
// address of a way, for the user with the given keys.
func newTestTunnel(t *testing.T, way string, ks keys, env transport.Env) *tunnel {
	t.Helper()
	tn := &tunnel{}
	tn.setup("test", func(ctx context.Context) (*leg, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "tcp", way)
		if err != nil {
			return nil, err
		}
		wire.TCP(ctx, c)
		if dl, ok := ctx.Deadline(); ok {
			c.SetDeadline(dl)
		}
		secure, agreed, err := ks.secure(c)
		c.SetDeadline(time.Time{})
		if err != nil {
			c.Close()
			return nil, err
		}
		return (&leg{conn: secure, raw: c, close: func() { c.Close() }}).agreedOn(agreed), nil
	}, env, ks, testLogger("client "+way))
	t.Cleanup(func() { tn.Close() })
	return tn
}

// current is the tunnel's first lane's session.
func (t *tunnel) current() *clientSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lane0().cs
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

// A session whose way is cut comes back over the same way at once, and a
// stream open across the cut carries every byte, once; and again after the
// way came back and held past its youth.
func TestSessionComesBack(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{})
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if tn.current().d == nil {
		t.Fatal("the session cannot move")
	}
	// A way lost young is made again once, at once.
	transfer(t, stream, 8<<20, 4*time.Millisecond, func() {
		made := w.connections()
		time.Sleep(200 * time.Millisecond)
		w.cut()
		for deadline := time.Now().Add(10 * time.Second); w.connections() == made && time.Now().Before(deadline); {
			time.Sleep(20 * time.Millisecond)
		}
	})
	if n := w.connections(); n < 2 {
		t.Errorf("%d connections over the way; the session did not come back after the cut", n)
	}
	if n := srv.sessions.Len(); n != 1 {
		t.Errorf("the server has %d sessions, want the one", n)
	}
}

// Stages to the same server and user share one session, each carrying it
// over its own way; in standby its bytes go over one, and when that way
// falls silent, the other carries them, soon, the stream open across.
func TestSessionStandby(t *testing.T) {
	srv := startEchoServer(t, true)
	first, second := newCutWay(t, srv.addr), newCutWay(t, srv.addr)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	defer keep.Close()
	a := newTestTunnel(t, first.addr(), ks, transport.Env{Keep: keep})
	b := newTestTunnel(t, second.addr(), ks, transport.Env{Keep: keep})
	if err := a.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := b.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.current() != b.current() || !a.Shares() || !b.Shares() {
		t.Fatal("the two stages do not share the session")
	}
	stream, err := a.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	var quietAt time.Time
	transfer(t, stream, 8<<20, 4*time.Millisecond, func() {
		time.Sleep(300 * time.Millisecond)
		if c := second.carried.Load(); c > 256<<10 {
			t.Errorf("in standby the second way carried %d bytes", c)
		}
		quietAt = time.Now()
		first.silent.Store(true)
		for second.carried.Load() < 1<<20 && time.Since(quietAt) < 10*time.Second {
			time.Sleep(10 * time.Millisecond)
		}
	})
	if c := second.carried.Load(); c < 1<<20 {
		t.Errorf("the second way carried %d bytes after the first fell silent", c)
	}
	if a.Standing() == false && b.Standing() == false {
		t.Error("neither way is standing")
	}
	if n := srv.sessions.Len(); n != 1 {
		t.Errorf("the server has %d sessions, want the one", n)
	}
}

// Split, the session's bytes go over all its ways at once.
func TestSessionSplit(t *testing.T) {
	srv := startEchoServer(t, true)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	defer keep.Close()
	env := transport.Env{Keep: keep, Split: true}
	var ways []*cutWay
	var tunnels []*tunnel
	for range 3 {
		w := newCutWay(t, srv.addr)
		tn := newTestTunnel(t, w.addr(), ks, env)
		if err := tn.Warm(context.Background()); err != nil {
			t.Fatal(err)
		}
		ways, tunnels = append(ways, w), append(tunnels, tn)
	}
	stream, err := tunnels[0].OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	transfer(t, stream, 16<<20, 0, nil)
	for i, w := range ways {
		if c := w.carried.Load(); c < 2<<20 {
			t.Errorf("way %d carried %d bytes of 32 MiB", i, c)
		}
	}
}

// When a way is shut for good and its chain closed, the session waits
// with nothing to carry it (it was chosen), and the next chain takes it
// up: the stream open on it goes on.
func TestSessionMovesToAnotherWay(t *testing.T) {
	srv := startEchoServer(t, true)
	first, second := newCutWay(t, srv.addr), newCutWay(t, srv.addr)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	defer keep.Close()

	saved := troubleAfter
	troubleAfter = 100 * time.Millisecond
	defer func() { troubleAfter = saved }()

	a := newTestTunnel(t, first.addr(), ks, transport.Env{Keep: keep})
	if err := a.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	a.Inherit(context.Background()) // chosen
	stream, err := a.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	trouble := a.Trouble()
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
		b := newTestTunnel(t, second.addr(), ks, transport.Env{Keep: keep})
		if err := b.Warm(context.Background()); err != nil { // ...and builds another
			t.Error(err)
			return
		}
		if cs := b.current(); cs == nil || cs.d == nil || cs.id != id {
			t.Error("the next way did not take the session up")
		}
	})
	if n := srv.sessions.Len(); n != 1 {
		t.Errorf("the server has %d sessions, want the one moved", n)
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
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{})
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
	keep := transport.NewKeeper()
	defer keep.Close()
	tn := newTestTunnel(t, srv.addr, userKeys(t, srv.public), transport.Env{Keep: keep})
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if tn.current().d != nil || tn.Shares() {
		t.Error("a session that can move, with a server that cannot")
	}
	transfer(t, stream, 256<<10, 0, nil)
}

// A link made before users existed (no user key) cannot ask to move.
func TestSessionWithoutAUserKey(t *testing.T) {
	srv := startEchoServer(t, true)
	tn := newTestTunnel(t, srv.addr, keys{server: srv.public}, transport.Env{})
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

// A session only tried ends when its stages let it go; one chosen waits,
// and ends with the keeper; neither stays on the server.
func TestSessionEnds(t *testing.T) {
	srv := startEchoServer(t, true)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	emptied := func(what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for srv.sessions.Len() != 0 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if n := srv.sessions.Len(); n != 0 {
			t.Errorf("%s: the server still has %d sessions", what, n)
		}
	}
	tried := newTestTunnel(t, srv.addr, ks, transport.Env{Keep: keep})
	if err := tried.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	tried.Close()
	emptied("after a chain only tried")

	chosen := newTestTunnel(t, srv.addr, ks, transport.Env{Keep: keep})
	if err := chosen.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	chosen.Inherit(context.Background())
	id := chosen.current().id
	for deadline := time.Now().Add(2 * time.Second); srv.sessions.Len() != 1 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond) // a new session's hello is not waited for
	}
	chosen.Close()
	time.Sleep(50 * time.Millisecond)
	if srv.sessions.Len() != 1 {
		t.Errorf("the chosen chain's session did not wait: %d", srv.sessions.Len())
	}
	next := newTestTunnel(t, srv.addr, ks, transport.Env{Keep: keep})
	if err := next.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	if next.current().id != id {
		t.Error("the next chain did not take the session that waited")
	}
	// The engine stops: its keeper first, which ends the session over
	// the way there is, then its chains.
	keep.Close()
	next.Close()
	emptied("after the engine stopped")
}

// A stream opened while the session's only way is being made again
// waits for it, and goes; one opened when it has been gone for longer
// than wayWait fails, so that it is seen.
func TestNewStreamWaitsForTheWay(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{})
	first, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()

	w.setShut(true) // the way is cut, and cannot be made again for now
	deadline := time.Now().Add(5 * time.Second)
	for tn.current().d.waylessFor() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the session did not lose its way")
		}
		time.Sleep(10 * time.Millisecond)
	}
	go func() {
		time.Sleep(700 * time.Millisecond)
		w.setShut(false)
	}()
	start := time.Now()
	again, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatalf("a stream opened while the way came back: %v", err)
	}
	defer again.Close()
	if d := time.Since(start); d < 500*time.Millisecond {
		t.Errorf("it did not wait for the way: %v", d)
	}
	transfer(t, again, 64<<10, 0, nil)

	saved := wayWait
	wayWait = 300 * time.Millisecond
	defer func() { wayWait = saved }()
	w.setShut(true)
	for tn.current().d.waylessFor() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	start = time.Now()
	if _, err := tn.OpenStream(context.Background()); !errors.Is(err, errNoWay) {
		t.Fatalf("a stream with no way for longer than wayWait: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("it waited %v", d)
	}
}

// A way gone silent (the network drops everything on it without a word)
// while another way of the session answers is stopped: it is given up once
// a ping goes unanswered for quietDead, and its loss counts against it. A
// way silent while every way is, the line perhaps stalling, is kept until
// deadAfter, and its loss does not count.
func TestQuietWayIsGivenUp(t *testing.T) {
	saved := clientDurable
	clientDurable.pingEvery, clientDurable.quietDead, clientDurable.deadAfter = 200*time.Millisecond, 500*time.Millisecond, 4*time.Second
	defer func() { clientDurable = saved }()

	srv := startEchoServer(t, true)
	first, second := newCutWay(t, srv.addr), newCutWay(t, srv.addr)
	ks := userKeys(t, srv.public)
	keep := transport.NewKeeper()
	defer keep.Close()
	news := make(chan transport.WayNews, 16)
	tell := func(n transport.WayNews) {
		if n.Lost {
			news <- n
		}
	}
	a := newTestTunnel(t, first.addr(), ks, transport.Env{Keep: keep, Ways: tell})
	b := newTestTunnel(t, second.addr(), ks, transport.Env{Keep: keep})
	stream, err := a.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if err := b.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.current() != b.current() {
		t.Fatal("the two ways do not carry one session")
	}
	first.silent.Store(true)
	start := time.Now()
	select {
	case n := <-news:
		if d := time.Since(start); d > 3*time.Second {
			t.Errorf("a silent way was given up after %v, another answering", d)
		}
		if !n.Counted {
			t.Error("the loss of a way silent while another answered does not count")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a silent way was not given up in 10 s, another answering")
	}

	// Both silent: kept until deadAfter, the loss not counted.
	first.silent.Store(false)
	for deadline := time.Now().Add(10 * time.Second); !a.Standing(); {
		if time.Now().After(deadline) {
			t.Fatal("the way did not come back")
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(time.Second)
	for len(news) > 0 {
		<-news
	}
	first.silent.Store(true)
	second.silent.Store(true)
	start = time.Now()
	select {
	case n := <-news:
		if d := time.Since(start); d < 3*time.Second {
			t.Errorf("a way silent with every other was given up after %v, before deadAfter", d)
		}
		if n.Counted {
			t.Error("the loss of a way silent with every other counts")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a way silent with every other was not given up after deadAfter")
	}
}

// A way lost young again and again is made again each time, until the engine
// takes the session to another kind of way (Quiet): at once the first two
// times, then after a pause that grows.
func TestAWayLostYoungIsMadeAgain(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{})
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// The server has the session once a byte came back through it.
	if err := echoBack(stream, "x"); err != nil {
		t.Fatal(err)
	}
	standing := func(made int) time.Duration {
		t.Helper()
		began := time.Now()
		for deadline := began.Add(10 * time.Second); w.connections() < made || !tn.Standing(); {
			if time.Now().After(deadline) {
				t.Fatalf("the way was not made again: %d connections", w.connections())
			}
			time.Sleep(10 * time.Millisecond)
		}
		return time.Since(began)
	}
	for lost, atOnce := range []bool{true, true, false} {
		w.cut()
		if took := standing(lost + 2); (took < 700*time.Millisecond) != atOnce {
			t.Errorf("lost %d times in a row, it was made again after %v", lost+1, took)
		}
	}
	tn.Quiet(true)
	n := w.connections()
	w.cut()
	time.Sleep(4 * time.Second)
	if m := w.connections(); m != n {
		t.Errorf("%d more connections once the engine left the way", m-n)
	}
	for young, want := range map[int]time.Duration{0: 0, 2: 0, 3: time.Second, 7: 5 * time.Second, 40: 5 * time.Second} {
		if got := againWait(young); got != want {
			t.Errorf("lost %d times in a row, a pause of %v, want %v", young, got, want)
		}
	}
}

// A session has at most as many streams open as its server says: more
// are refused at once, and once some are closed, new ones are taken.
func TestMostStreams(t *testing.T) {
	for _, moving := range []bool{false, true} {
		srv := startEchoServerWith(t, moving, func(cfg *ServerConfig) { cfg.MostStreams = func() int { return 4 } })
		// smux asks for a stream before it notes that there is one: a
		// refusal that comes in between is lost. Over a network none
		// does; from a server on this machine, busy, one in thirty did.
		far := newFarWay(t, srv.addr, 50*time.Millisecond)
		tn := newTestTunnel(t, far.addr(), userKeys(t, srv.public), transport.Env{})
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		echoes := func(s net.Conn) bool {
			s.SetDeadline(time.Now().Add(3 * time.Second))
			if _, err := s.Write([]byte("hello")); err != nil {
				return false
			}
			got := make([]byte, 5)
			_, err := io.ReadFull(s, got)
			s.SetDeadline(time.Time{})
			return err == nil && string(got) == "hello"
		}
		var open []net.Conn
		for range 4 {
			s, err := tn.OpenStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !echoes(s) {
				t.Fatalf("moving %v: one of the first four does not answer", moving)
			}
			open = append(open, s)
		}
		s, err := tn.OpenStream(ctx)
		if err == nil {
			start := time.Now()
			if echoes(s) {
				t.Errorf("moving %v: a fifth stream was carried", moving)
			} else if time.Since(start) > 2*time.Second {
				t.Errorf("moving %v: the fifth was refused only after %v", moving, time.Since(start))
			}
			s.Close()
		}
		open[0].Close()
		time.Sleep(200 * time.Millisecond)
		s, err = tn.OpenStream(ctx)
		if err != nil || !echoes(s) {
			t.Errorf("moving %v: once one closed, a new one was not carried: %v", moving, err)
		}
		if s != nil {
			s.Close()
		}
		for _, o := range open[1:] {
			o.Close()
		}
		cancel()
	}
}
