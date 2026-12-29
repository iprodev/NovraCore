// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/transport"
)

// madeUp is a server, whose streams echo unless serve does something else with them, and
// tunnels to it over lines, in made-up time: in a bubble of synctest's.
type madeUp struct {
	ctx   context.Context
	cfg   ServerConfig
	ks    keys
	serve func(s net.Conn)
	said  logged // what both ends log
	out   *testWriter

	mu    sync.Mutex
	conns []net.Conn // all there were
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
	m := &madeUp{out: &testWriter{t: t}, cfg: ServerConfig{PrivateKey: priv, Sessions: NewSessions()}, ks: userKeys(t, pub), serve: func(s net.Conn) { io.Copy(s, s) }}
	m.cfg.Logger = m.logger("server")
	var cancel context.CancelFunc
	m.ctx, cancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		// One may be being made yet, or be read from: these have no deadlines.
		cancel()
		m.mu.Lock()
		defer m.mu.Unlock()
		for _, c := range m.conns {
			c.Close()
		}
		m.out.ends()
	})
	return m
}

func (m *madeUp) logger(who string) *slog.Logger {
	return slog.New(slog.NewTextHandler(io.MultiWriter(&m.said, m.out), &slog.HandlerOptions{Level: slog.LevelDebug})).With("who", who)
}

// testWriter has what is written in a test's own output, said where it fails or is told to,
// until that ends: some of what was going on in it says so only then.
type testWriter struct {
	mu sync.Mutex
	t  *testing.T // nil, once it ended
}

func (w *testWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.t == nil {
		return len(p), nil
	}
	return w.t.Output().Write(p)
}

func (w *testWriter) ends() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.t = nil
}

// rawConn is a thinConn as a net.Conn, between two addresses.
type rawConn struct {
	thinConn
	local, remote *net.TCPAddr
}

func (c rawConn) LocalAddr() net.Addr            { return c.local }
func (c rawConn) RemoteAddr() net.Addr           { return c.remote }
func (rawConn) SetDeadline(time.Time) error      { return nil }
func (rawConn) SetReadDeadline(time.Time) error  { return nil }
func (rawConn) SetWriteDeadline(time.Time) error { return nil }

// fairLine is a line that loses nothing and carries so many bytes a second each way, a word
// taking so long there and back.
func fairLine(rate float64, trip time.Duration) *thinLine {
	return &thinLine{rate: [2]float64{rate, rate}, delay: [2]time.Duration{trip / 2, trip / 2}, random: rand.New(rand.NewPCG(1, 7))}
}

// over is what makes a connection to the server over l, as TCP does: a word there and back
// before anything goes. made counts them. The server sees the client at from, and knows the
// way in by its kind and port.
func (m *madeUp) over(l *thinLine, kind string, port int, from string, made *atomic.Int32) func(ctx context.Context) (*leg, error) {
	cfg := m.cfg
	cfg.Way, cfg.Port, cfg.Name = kind, port, fmt.Sprintf("%s:%d", kind, port)
	client, server := net.TCPAddrFromAddrPort(netip.MustParseAddrPort(from)), &net.TCPAddr{IP: net.IPv4(203, 0, 113, 1), Port: port}
	return func(ctx context.Context) (*leg, error) {
		select {
		case <-time.After(l.trip()):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		made.Add(1)
		up, down := l.pipe(0), l.pipe(1)
		c, s := rawConn{thinConn{down, up}, client, server}, rawConn{thinConn{up, down}, server, client}
		m.mu.Lock()
		m.conns = append(m.conns, c, s)
		m.mu.Unlock()
		go func() {
			defer s.Close()
			if sec, err := HandshakeFrom(s, cfg, from); err == nil {
				Run(m.ctx, sec, cfg, func(_ context.Context, s net.Conn) { m.serve(s) })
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

// tunnel is a client stage's of a kind to the server, whose connections dial makes.
func (m *madeUp) tunnel(kind string, dial func(ctx context.Context) (*leg, error), env transport.Env) *tunnel {
	tn := &tunnel{}
	env.Logger = m.logger("client")
	tn.setup(kind, dial, env, m.ks, env.Logger.With("component", kind))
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
		far := m.over(fairLine(1e6, 3200*time.Millisecond), "scrambled", 9443, "192.0.2.1:40000", &made)
		first, second := m.tunnel("scrambled", far, env), m.tunnel("scrambled", far, env)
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

// carriedBy is which way carries the session of d now, as says tells of it.
func carriedBy(d *durable, says func(w *way) string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.primary == nil {
		return "none"
	}
	return says(d.primary)
}

// The way that carries the session has its connection made anew every 28 seconds, before the
// network stops it, and another beside it takes five times as long to answer. The new
// connection has the session at once, though nothing was asked on it yet: at neither end is
// it on the slow one for a moment.
func TestARenewedWayKeepsTheSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMadeUp(t)
		var made, madeFar atomic.Int32
		env := transport.Env{Trial: transport.NewGate(), Keep: transport.NewKeeper()}
		defer env.Keep.Close()
		far := m.tunnel("cdn", m.over(fairLine(1e6, 1200*time.Millisecond), "cdn", 443, "192.0.2.2:40000", &madeFar), env)
		env.Renew = transport.Renewal{After: [2]time.Duration{28 * time.Second, 28 * time.Second}}
		near := m.tunnel("scrambled", m.over(fairLine(1e6, 230*time.Millisecond), "scrambled", 9443, "192.0.2.1:40000", &made), env)
		defer far.Close()
		defer near.Close()
		s, err := near.OpenStream(m.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if err := far.Warm(m.ctx); err != nil {
			t.Fatal(err)
		}
		slow := func() *way {
			far.mu.Lock()
			defer far.mu.Unlock()
			return far.lane0().own
		}
		d := near.current().d
		server := func() *durable {
			m.cfg.Sessions.mu.Lock()
			defer m.cfg.Sessions.mu.Unlock()
			for _, s := range m.cfg.Sessions.byName {
				return s.d
			}
			return nil
		}()
		var most time.Duration
		over := make(chan struct{})
		go func() {
			for {
				most = max(most, asks(s, 200))
				select {
				case <-time.After(300 * time.Millisecond):
				case <-over:
					over <- struct{}{}
					return
				}
			}
		}()
		time.Sleep(3 * time.Second)
		var looks, client, serves int
		for made.Load() <= 20 {
			time.Sleep(20 * time.Millisecond)
			looks++
			if own := slow(); carriedBy(d, func(w *way) string {
				if w == own {
					return "slow"
				}
				return ""
			}) == "slow" {
				client++
			}
			if carriedBy(server, func(w *way) string { return w.name }) == "cdn:443" {
				serves++
			}
		}
		over <- struct{}{}
		<-over
		if client > 0 || serves > 0 {
			t.Errorf("in twenty renewals the session was on the slow way for %v at the client's end and %v at the server's", time.Duration(client)*20*time.Millisecond, time.Duration(serves)*20*time.Millisecond)
		}
		if most > 600*time.Millisecond {
			t.Errorf("an answer took %v", most)
		}
		t.Logf("%d looks, most %v, %d and %d connections", looks, most, made.Load(), madeFar.Load())
	})
}

// So it is at the server's end, which is not told that the one is made in the other's place,
// where a word came on the slow way just as the client let the one before go.
func TestTheServerKeepsToARenewedWay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := newDurable(clientDurable, testLogger("client")), newDurable(serverDurable, testLogger("server"))
		defer a.Close()
		defer b.Close()
		open := streamsOver(t, a, b, func(s net.Conn) { io.Copy(s, s) })
		join := func(l *thinLine, name string) (client, server *way) {
			t.Helper()
			up, down := l.pipe(0), l.pipe(1)
			hasClient, hasServer := a.hasReceived(), b.hasReceived()
			client, err := a.attachWay(thinConn{down, up}, hasServer, wayOptions{leaves: true, times: true, fills: true, pads: true})
			if err != nil {
				t.Fatal(err)
			}
			server, err = b.attachWay(thinConn{up, down}, hasClient, wayOptions{leaves: true, times: true, fills: true, pads: true, mayAsk: true, name: name})
			if err != nil {
				t.Fatal(err)
			}
			return client, server
		}
		near, far := fairLine(1e6, 230*time.Millisecond), fairLine(1e6, 1200*time.Millisecond)
		old, _ := join(near, "scrambled:9443")
		_, slow := join(far, "cdn:443")
		s := open()
		defer s.Close()
		for range 10 {
			if took := asks(s, 100); took > 300*time.Millisecond {
				t.Fatalf("an answer took %v", took)
			}
			// Until a word came on the slow one a moment ago.
			for since := time.Hour; since > 20*time.Millisecond; time.Sleep(5 * time.Millisecond) {
				b.mu.Lock()
				since = time.Since(slow.heard)
				b.mu.Unlock()
			}
			own, _ := join(near, "scrambled:9443")
			a.tookPlace(own, old)
			a.retire(old)
			old = own
			go asks(s, 100)
			for range 60 {
				time.Sleep(10 * time.Millisecond)
				if on := carriedBy(b, func(w *way) string { return w.name }); on != "scrambled:9443" {
					t.Fatalf("the server's end is on %s", on)
				}
			}
			time.Sleep(3 * time.Second)
		}
	})
}

// stand has nothing get through l for so long, what is under way on it neither.
func (l *thinLine) stand(d time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	until := time.Now().Add(d)
	for dir := range l.free {
		l.free[dir] = later(l.free[dir], until)
	}
}

// trip is how long a word takes over l there and back.
func (l *thinLine) trip() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.delay[0] + l.delay[1]
}

// takes has a word take so long there and back over l from now on.
func (l *thinLine) takes(trip time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.delay = [2]time.Duration{trip / 2, trip / 2}
}

// A new stream goes on the lane that answers sooner: not on one that stands still, which
// carries nothing and so is the least busy, nor on one that has got six times as slow. And
// on two that are alike they spread.
func TestANewStreamGoesWhereItIsAnsweredSooner(t *testing.T) {
	for _, c := range []struct {
		name   string
		beside bool          // a download on either lane
		soon   time.Duration // within which nearly all are answered
		does   func(slow *thinLine)
	}{
		{"one stands", false, 500 * time.Millisecond, func(l *thinLine) {
			for range 4 {
				time.Sleep(35 * time.Second)
				l.stand(10 * time.Second)
			}
		}},
		{"one stands beside downloads", true, 3 * time.Second, func(l *thinLine) {
			for range 4 {
				time.Sleep(35 * time.Second)
				l.stand(10 * time.Second)
			}
		}},
		{"one gets slow", false, 500 * time.Millisecond, func(l *thinLine) {
			for range 3 {
				time.Sleep(20 * time.Second)
				l.takes(6 * 230 * time.Millisecond)
				time.Sleep(20 * time.Second)
				l.takes(230 * time.Millisecond)
			}
		}},
		{"one gets slow beside downloads", true, 3 * time.Second, func(l *thinLine) {
			for range 3 {
				time.Sleep(20 * time.Second)
				l.takes(6 * 230 * time.Millisecond)
				time.Sleep(20 * time.Second)
				l.takes(230 * time.Millisecond)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := newMadeUp(t)
				m.serve = (&thinUser{}).serve
				lines := [2]*thinLine{fairLine(250e3, 230*time.Millisecond), fairLine(250e3, 230*time.Millisecond)}
				var made [2]atomic.Int32
				var begun atomic.Int32
				tn := m.tunnel("scrambled", func(ctx context.Context) (*leg, error) {
					on := 0
					if begun.Add(1) == 2 {
						on = 1 // the second lane's; what is made anew is the first's
					}
					return m.over(lines[on], "scrambled", 9443, "192.0.2.1:4000"+string(rune('0'+on)), &made[on])(ctx)
				}, transport.Env{Trial: transport.NewGate(), Lanes: 2})
				defer tn.Close()
				if err := tn.Warm(m.ctx); err != nil {
					t.Fatal(err)
				}
				css := laneSessions(t, tn, 2)
				time.Sleep(5 * time.Second)
				over := make(chan struct{})
				var all sync.WaitGroup
				if c.beside {
					for _, cs := range css {
						s, err := cs.openStream(m.ctx)
						if err != nil {
							t.Fatal(err)
						}
						s.Write([]byte("d"))
						all.Go(func() { io.Copy(io.Discard, s) })
						all.Go(func() { <-over; s.Close() })
					}
				}
				var mu sync.Mutex
				var took []time.Duration
				done := make(chan struct{})
				go func() { c.does(lines[0]); close(done) }()
				for more := true; more; {
					all.Go(func() {
						s, err := tn.OpenStream(m.ctx)
						if err != nil {
							t.Error(err)
							return
						}
						defer s.Close()
						began := time.Now()
						s.Write([]byte("t"))
						d := noAnswer
						if ask(s, 300, 300) == nil {
							if _, err := io.ReadFull(s, make([]byte, 300)); err == nil {
								d = time.Since(began)
							}
						}
						mu.Lock()
						defer mu.Unlock()
						took = append(took, d)
					})
					select {
					case <-time.After(500 * time.Millisecond):
					case <-done:
						more = false
					}
				}
				close(over)
				all.Wait()
				if s := share(took, c.soon); s < 95 || len(took) < 200 {
					t.Errorf("%.1f %% of %d new streams were answered within %v", s, len(took), c.soon)
				}
				t.Logf("%d connections over the one line, %d over the other", made[0].Load(), made[1].Load())
			})
		})
	}
}

// What the application logs of the ways of a session says which way each is of, as the
// server's log does, whichever stage began the session; and which lane. And each minute in
// which a session carries something either end says over which way, how much, how many
// streams are open and how much waits.
func TestTheLogSaysWhichWayAndLane(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newMadeUp(t)
		var made, madeFar atomic.Int32
		env := transport.Env{Trial: transport.NewGate(), Keep: transport.NewKeeper()}
		defer env.Keep.Close()
		line := fairLine(1e6, 1200*time.Millisecond)
		far := m.tunnel("cdn", m.over(line, "cdn", 443, "192.0.2.2:40000", &madeFar), env)
		near := m.tunnel("scrambled", m.over(fairLine(1e6, 200*time.Millisecond), "scrambled", 9443, "192.0.2.1:40000", &made), env)
		defer far.Close()
		defer near.Close()
		// It begins on the slow way, and goes on over the other.
		s, err := far.OpenStream(m.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		asks(s, 100) // the server knows of the session then
		if err := near.Warm(m.ctx); err != nil {
			t.Fatal(err)
		}
		idle, err := far.OpenStream(m.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer idle.Close()
		for range 200 {
			if took := asks(s, 10<<10); took > 2*time.Second {
				t.Fatalf("an answer took %v", took)
			}
			time.Sleep(time.Second)
		}
		moved := []string{"a way that answers much sooner carries the session", "way=scrambled:9443", `"the way before"=cdn:443`}
		if l := m.said.with(append(moved, "who=client", "lane=0", "component=session")...); len(l) != 1 {
			t.Errorf("the client says %d times that it goes on over the other way", len(l))
		}
		for _, who := range []string{"who=client", "who=server"} {
			lines := m.said.with(who, "what the session carried", "way=scrambled:9443", "streams=2", `"KB waiting"=0`)
			if len(lines) < 2 || len(lines) > 4 {
				t.Errorf("%s: %d lines in some three minutes and a half", who, len(lines))
				continue
			}
			var up, down int
			last := lines[len(lines)-1]
			if _, err := fmt.Sscanf(last[strings.Index(last, `"KB up"`):], `"KB up"=%d "KB down"=%d`, &up, &down); err != nil || up < 400 || up > 620 || down < 400 || down > 620 {
				t.Errorf("%s: %d KB up and %d KB down in a minute: %s", who, up, down, last)
			}
		}
		// One that carries nothing says nothing.
		time.Sleep(2 * time.Minute)
		before := len(m.said.with("what the session carried"))
		time.Sleep(10 * time.Minute)
		if n := len(m.said.with("what the session carried")); n != before {
			t.Errorf("%d lines of a session that carried nothing", n-before)
		}
	})
}
