// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// madeUp is a server whose streams echo, and tunnels to it over lines, in made-up time:
// in a bubble of synctest's.
type madeUp struct {
	t    *testing.T
	ctx  context.Context
	cfg  ServerConfig
	ks   keys
	said logged // what both ends log
}

// logged holds what is logged.
type logged struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// with is each line with all of the words.
func (l *logged) with(words ...string) (lines []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
next:
	for line := range strings.Lines(l.b.String()) {
		for _, w := range words {
			if !strings.Contains(line, w) {
				continue next
			}
		}
		lines = append(lines, strings.TrimSpace(line))
	}
	return lines
}

func newMadeUp(t *testing.T) *madeUp {
	t.Helper()
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	m := &madeUp{t: t, cfg: ServerConfig{PrivateKey: priv, Sessions: NewSessions()}, ks: userKeys(t, pub)}
	m.cfg.Logger = m.logger("server")
	var cancel context.CancelFunc
	m.ctx, cancel = context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return m
}

func (m *madeUp) logger(who string) *slog.Logger {
	return slog.New(slog.NewTextHandler(io.MultiWriter(&m.said, testWriter{m.t}), &slog.HandlerOptions{Level: slog.LevelDebug})).With("who", who)
}

// testWriter has what is written in a test's own output, said where it fails or is told to.
type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) { return w.t.Output().Write(p) }

// rawConn is a thinConn as a net.Conn.
type rawConn struct{ thinConn }

func (rawConn) LocalAddr() net.Addr              { return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 40000} }
func (rawConn) RemoteAddr() net.Addr             { return &net.TCPAddr{IP: net.IPv4(203, 0, 113, 1), Port: 443} }
func (rawConn) SetDeadline(time.Time) error      { return nil }
func (rawConn) SetReadDeadline(time.Time) error  { return nil }
func (rawConn) SetWriteDeadline(time.Time) error { return nil }

// fairLine is a line that loses nothing and carries so many bytes a second each way, a word
// taking so long there and back.
func fairLine(rate float64, trip time.Duration) *thinLine {
	return &thinLine{rate: [2]float64{rate, rate}, delay: [2]time.Duration{trip / 2, trip / 2}, random: rand.New(rand.NewPCG(1, 7))}
}

// over is what makes a connection to the server over l, as TCP does: a word there and back
// before anything goes. made counts them.
func (m *madeUp) over(l *thinLine, made *atomic.Int32) func(ctx context.Context) (*leg, error) {
	return func(ctx context.Context) (*leg, error) {
		select {
		case <-time.After(l.delay[0] + l.delay[1]):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		made.Add(1)
		up, down := l.pipe(0), l.pipe(1)
		c, s := rawConn{thinConn{down, up}}, rawConn{thinConn{up, down}}
		go func() {
			defer s.Close()
			if sec, err := Handshake(s, m.cfg); err == nil {
				Run(m.ctx, sec, m.cfg, func(_ context.Context, s net.Conn) { io.Copy(s, s) })
			}
		}()
		stop := context.AfterFunc(ctx, func() { c.Close() })
		secure, agreed, err := m.ks.secure(c)
		if !stop() || err != nil {
			c.Close()
			if err == nil {
				err = ctx.Err()
			}
			return nil, err
		}
		return (&leg{conn: secure, raw: c, close: func() { c.Close() }}).agreedOn(agreed), nil
	}
}

// tunnel is a client stage's to the server, whose connections dial makes.
func (m *madeUp) tunnel(dial func(ctx context.Context) (*leg, error), env transport.Env) *tunnel {
	tn := &tunnel{}
	tn.setup(dial, env, m.ks, m.logger("client"))
	return tn
}

// asks asks for size bytes over s, which answers with what it is sent, and says how long
// that took; noAnswer, where nothing came in a minute.
func asks(s net.Conn, size int) time.Duration {
	began := time.Now()
	s.SetDeadline(began.Add(time.Minute))
	if _, err := s.Write(make([]byte, size)); err != nil {
		return noAnswer
	}
	if _, err := io.ReadFull(s, make([]byte, size)); err != nil {
		return noAnswer
	}
	return time.Since(began)
}

// A connection over a path longer than a silent one is waited for is not taken for one that
// the network stopped, at either end: how long a word takes on it is known from its own
// making, before a ping of it was answered. So the first of all is kept, and one that joins
// it has the session's bytes and is not passed over again.
func TestAFarWayIsNotTakenForStopped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMadeUp(t)
		var made atomic.Int32
		env := transport.Env{Trial: transport.NewGate(), Keep: transport.NewKeeper()}
		far := m.over(fairLine(1e6, 3200*time.Millisecond), &made)
		first, second := m.tunnel(far, env), m.tunnel(far, env)
		defer env.Keep.Close()
		defer first.Close()
		defer second.Close()
		s, err := first.OpenStream(m.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for n := range 20 {
			switch n {
			case 8:
				if s2, err := second.OpenStream(m.ctx); err != nil {
					t.Errorf("another does not join it: %v", err)
				} else {
					defer s2.Close()
				}
			case 12:
				first.Close()
			}
			if took := asks(s, 100); took > 3500*time.Millisecond {
				t.Errorf("what was asked %d. was answered after %v", n+1, took)
			}
			time.Sleep(time.Second)
		}
		if n := made.Load(); n != 2 {
			t.Errorf("%d connections were made, and not two", n)
		}
		for _, words := range []string{"does not answer", "nothing comes on the connection any more"} {
			if l := m.said.with(words); len(l) > 0 {
				t.Errorf("%d times: %s", len(l), l[0])
			}
		}
	})
}
