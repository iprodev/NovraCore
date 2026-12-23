// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// laneSessions waits until the tunnel's lanes all have a session, and
// returns them, lane by lane.
func laneSessions(t *testing.T, tn *tunnel, want int) []*clientSession {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		tn.mu.Lock()
		var css []*clientSession
		for _, ln := range tn.lanes {
			if ln.cs != nil && !ln.cs.dead() {
				css = append(css, ln.cs)
			}
		}
		n := len(tn.lanes)
		tn.mu.Unlock()
		if n == want && len(css) == want {
			return css
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d lanes, %d with a session; want %d", n, len(css), want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// laneOf is the lane whose session has the stream count changed by open.
func streamsOf(css []*clientSession) []int {
	n := make([]int, len(css))
	for i, cs := range css {
		n[i] = cs.mux.NumStreams()
	}
	return n
}

// pump keeps a stream busy, echoing big writes back, until stop.
func pump(stream net.Conn, stop <-chan struct{}) {
	go io.Copy(io.Discard, stream)
	buf := make([]byte, 32<<10)
	for {
		select {
		case <-stop:
			return
		default:
		}
		if _, err := stream.Write(buf); err != nil {
			return
		}
	}
}

// A tunnel with lanes opens them beside the first, each a session of its
// own on the server; a stream opened while one lane carries a download
// goes on another, and streams spread over the lanes that are idle.
func TestLanesSpreadStreams(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{Lanes: 3})
	busy, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	css := laneSessions(t, tn, 3)
	// The server counts one once it has told the client that it is there.
	for end := time.Now().Add(5 * time.Second); srv.sessions.Len() != 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Errorf("the server has %d sessions, want 3", srv.sessions.Len())
			break
		}
	}
	if got := streamsOf(css); got[0] != 1 || got[1] != 0 || got[2] != 0 {
		t.Fatalf("streams by lane %v; the first stream is not on the first lane", got)
	}
	stop := make(chan struct{})
	defer close(stop)
	go pump(busy, stop)
	time.Sleep(300 * time.Millisecond)
	var opened []net.Conn
	defer func() {
		for _, s := range opened {
			s.Close()
		}
	}()
	for range 2 {
		s, err := tn.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, s)
		if err := echoBack(s, "hello"); err != nil {
			t.Fatal(err)
		}
	}
	if got := streamsOf(css); got[0] != 1 || got[1] != 1 || got[2] != 1 {
		t.Errorf("streams by lane %v, want one each: the busy lane took a new stream, or two went on one", got)
	}
}

func echoBack(c net.Conn, msg string) error {
	c.SetDeadline(time.Now().Add(10 * time.Second))
	defer c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte(msg)); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	_, err := io.ReadFull(c, got)
	if err == nil && string(got) != msg {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// Every lane's way comes back when the connections are cut, and a stream
// open on a lane after the first carries every byte across. (Cut twice in
// a row while young, a way is not made again: TestAWayLostYoungTwice.)
func TestLanesComeBack(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{Lanes: 2})
	first, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	laneSessions(t, tn, 2)
	stop := make(chan struct{})
	go pump(first, stop)
	defer close(stop)
	time.Sleep(200 * time.Millisecond)
	second, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	transfer(t, second, 4<<20, 3*time.Millisecond, func() {
		for range 1 {
			time.Sleep(200 * time.Millisecond)
			w.cut()
		}
	})
	if n := srv.sessions.Len(); n != 2 {
		t.Errorf("the server has %d sessions, want the 2", n)
	}
}

// A server that keeps no sessions that can move: one lane, one
// connection.
func TestLanesNeedSessionsThatMove(t *testing.T) {
	srv := startEchoServer(t, false)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{Lanes: 3})
	s, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := echoBack(s, "hello"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	tn.mu.Lock()
	n := len(tn.lanes)
	tn.mu.Unlock()
	if n != 1 || w.connections() != 1 {
		t.Errorf("%d lanes, %d connections; want 1 and 1", n, w.connections())
	}
}

// A way over DNS has one lane.
func TestLanesNotOverDNS(t *testing.T) {
	srv := startEchoServer(t, true)
	tn := newTestTunnel(t, srv.addr, userKeys(t, srv.public), transport.Env{Lanes: 3})
	tn.last = true
	if err := tn.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	tn.mu.Lock()
	n := len(tn.lanes)
	tn.mu.Unlock()
	if n != 1 {
		t.Errorf("%d lanes over DNS, want 1", n)
	}
}

// Closed, the tunnel ends every lane's session; one opened beside that
// comes after is let go.
func TestLanesClose(t *testing.T) {
	srv := startEchoServer(t, true)
	tn := newTestTunnel(t, srv.addr, userKeys(t, srv.public), transport.Env{Lanes: 3})
	if err := tn.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	laneSessions(t, tn, 3)
	tn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for srv.sessions.Len() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if n := srv.sessions.Len(); n != 0 {
		t.Errorf("the server still has %d sessions", n)
	}
}

// Two stages to the same server and user, each with lanes, share them
// lane by lane: each lane is one session on the server, carried by both
// stages' ways; when the first stage's ways fall silent, every lane goes
// on over the second's.
func TestLanesShared(t *testing.T) {
	srv := startEchoServer(t, true)
	first, second := newCutWay(t, srv.addr), newCutWay(t, srv.addr)
	keep := transport.NewKeeper()
	defer keep.Close()
	ks := userKeys(t, srv.public)
	a := newTestTunnel(t, first.addr(), ks, transport.Env{Keep: keep, Lanes: 2})
	b := newTestTunnel(t, second.addr(), ks, transport.Env{Keep: keep, Lanes: 2})
	if err := a.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	ca := laneSessions(t, a, 2)
	if err := b.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	cb := laneSessions(t, b, 2)
	for i := range ca {
		if ca[i] != cb[i] {
			t.Errorf("lane %d: the stages have sessions of their own", i)
		}
	}
	if n := srv.sessions.Len(); n != 2 {
		t.Errorf("the server has %d sessions, want 2", n)
	}
	if n := second.connections(); n != 2 {
		t.Errorf("the second stage made %d connections, want one a lane", n)
	}
	stream, err := a.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	transfer(t, stream, 2<<20, 3*time.Millisecond, func() {
		time.Sleep(150 * time.Millisecond)
		first.silent.Store(true)
	})
}

// lockedBuffer is a log written to from several goroutines.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// The log says, at the level a user reads it at, each connection to the
// server that is up, and how many are; and where the server keeps no
// sessions that move, that there is one alone.
func TestLanesSaidInTheLog(t *testing.T) {
	srv := startEchoServer(t, true)
	tn := newTestTunnel(t, srv.addr, userKeys(t, srv.public), transport.Env{Lanes: 3})
	var log lockedBuffer
	tn.log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := tn.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	laneSessions(t, tn, 3)
	for _, want := range []string{`connection="1 of 3"`, `connection="2 of 3"`, `connection="3 of 3"`} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log does not say %s:\n%s", want, log.String())
		}
	}
	if !strings.Contains(log.String(), "up=3") {
		t.Errorf("the log does not say three are up:\n%s", log.String())
	}

	still := startEchoServer(t, false)
	one := newTestTunnel(t, still.addr, userKeys(t, still.public), transport.Env{Lanes: 3})
	var said lockedBuffer
	one.log = slog.New(slog.NewTextHandler(&said, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := one.Warm(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "one connection to the server, not more: the server keeps no sessions that move") {
		t.Errorf("the log of a server without sessions that move:\n%s", said.String())
	}
}

// The log says, where the user reads it, why a way was lost and how long
// it lived: silent, or closed.
func TestLossesSaidInTheLog(t *testing.T) {
	saved := clientDurable
	// The way alone, silent: given up after deadAfter.
	clientDurable.pingEvery, clientDurable.quietDead, clientDurable.deadAfter = 200*time.Millisecond, 500*time.Millisecond, 2*time.Second
	defer func() { clientDurable = saved }()

	srv := startEchoServer(t, true)
	w := newCutWay(t, srv.addr)
	tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{})
	var log lockedBuffer
	tn.log = slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	// The server has the session once a byte came back through it.
	stream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := stream.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Time{})
	w.silent.Store(true)
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(log.String(), "it went silent") {
		if time.Now().After(deadline) {
			t.Fatalf("a silent way's loss was not said:\n%s", log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A try made while it was silent is cut short.
	w.silent.Store(false)
	w.cut()
	deadline = time.Now().Add(20 * time.Second)
	for !strings.Contains(log.String(), "the way came back") {
		if time.Now().After(deadline) {
			t.Fatalf("the way did not come back:\n%s", log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	w.cut()
	deadline = time.Now().Add(10 * time.Second)
	for !strings.Contains(log.String(), "closed it") && !strings.Contains(log.String(), "was reset") {
		if time.Now().After(deadline) {
			t.Fatalf("a closed way's loss was not said:\n%s", log.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "lived=") || !strings.Contains(log.String(), "carried=") {
		t.Errorf("how long it lived and what it carried:\n%s", log.String())
	}
}
