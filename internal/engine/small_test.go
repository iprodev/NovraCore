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
	ln, err := (&net.ListenConfig{Control: smallPackets}).Listen(context.Background(), "tcp", "127.0.0.1:0")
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

// littleBench is a server with a way over DNS and an XHTTP way through a
// stingyWay, an engine connected to it over DNS on a network where the
// way over DNS carried and XHTTP carried little a minute ago, and what an
// application asks through it all along: an echo of 200 bytes every
// 300 ms, and where fetching is set, 32 KiB every second.
type littleBench struct {
	e        *Engine
	p        config.Profile
	x, dns   int
	stingy   *stingyWay
	network  string
	before   time.Time
	asked    atomic.Int64
	answered atomic.Int64
	fetching atomic.Bool
}

func newLittleBench(t *testing.T, ctx context.Context, after int64, learn string) *littleBench {
	t.Helper()
	retry, first, off, most, look := smallRetry, bestFirst, bestOffDNS, bestDNSMax, bestLook
	t.Cleanup(func() {
		setKnobs(func() { smallRetry, bestFirst, bestOffDNS, bestDNSMax, bestLook = retry, first, off, most, look })
	})
	setKnobs(func() {
		smallRetry, bestFirst, bestOffDNS, bestDNSMax, bestLook = 0, 3*time.Second, 5*time.Second, 5*time.Second, 200*time.Millisecond
	})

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
	t.Cleanup(func() { stop(); <-done })
	serving(t, srv)
	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	b := &littleBench{x: -1, dns: -1, network: "wifi:cafe"}
	if b.p, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}
	b.stingy = newStingyWay(t, fmt.Sprintf("127.0.0.1:%d", xPort), after)
	for i, c := range b.p.Chains {
		switch {
		case c.OverDNS():
			b.dns = i
		case c.Session != nil && c.Session.Type == "xhttp":
			b.x = i
			var opts map[string]any
			json.Unmarshal(c.Session.Options, &opts)
			opts["server"] = b.stingy.ln.Addr().String()
			st := *c.Session
			st.Options, _ = json.Marshal(opts)
			b.p.Chains[i].Session = &st
		}
	}
	if b.x < 0 || b.dns < 0 {
		t.Fatalf("the link's ways: %v", b.p.Chains)
	}

	echo := serveTCP(t, func(c net.Conn) { io.Copy(c, c) })
	big := serveTCP(t, func(c net.Conn) { c.Write(make([]byte, 32<<10)) })
	cfg := Config{Registry: builtin.Registry(), Network: func() string { return b.network }}
	if path := os.Getenv("NOVRA_TEST_LOG_FILE"); path != "" {
		out, err := os.Create(path)
		if err == nil {
			t.Cleanup(func() { out.Close() })
			cfg.Logger = slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}
	}
	b.e = New(cfg)
	b.before = time.Now()
	b.e.noteCarried(b.network, b.p.Chains, b.p.Chains[b.dns], true, b.before.Add(-time.Hour))
	b.e.noteCarried(b.network, b.p.Chains, b.p.Chains[b.x], false, b.before.Add(-time.Minute))
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.e.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stopEngine(); <-stopped })
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo}
	settings.Discovery.Enabled = false
	settings.Ways.Learn = learn
	if err := b.e.Connect(ctx, b.p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	var st Status
	for st = b.e.Status(); st.State != StateConnected; st = b.e.Status() {
		if st.State == StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(st.Chain, "dns") {
		t.Fatalf("connected over %s, not DNS, though XHTTP carried little here", st.Chain)
	}
	through := func(dst string) net.Conn {
		conn, err := net.DialTimeout("tcp", st.SOCKS5, time.Second)
		if err != nil {
			return nil
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		to, _ := transport.ParseAddress(dst)
		if socks5.Connect(conn, to) != nil {
			conn.Close()
			return nil
		}
		return conn
	}
	lctx, stopLoad := context.WithCancel(ctx)
	t.Cleanup(stopLoad)
	go func() {
		for lctx.Err() == nil {
			go func() {
				b.asked.Add(1)
				conn := through(echo)
				if conn == nil {
					return
				}
				defer conn.Close()
				msg := make([]byte, 200)
				conn.Write(msg)
				if _, err := io.ReadFull(conn, msg); err == nil {
					b.answered.Add(1)
				}
			}()
			time.Sleep(300 * time.Millisecond)
		}
	}()
	go func() {
		for lctx.Err() == nil {
			if b.fetching.Load() {
				go func() {
					if conn := through(big); conn != nil {
						io.Copy(io.Discard, conn)
						conn.Close()
					}
				}()
			}
			time.Sleep(time.Second)
		}
	}()
	return b
}

// serveTCP serves each connection with f, and returns its address.
func serveTCP(t *testing.T, f func(net.Conn)) string {
	t.Helper()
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
			go func() { f(c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// awaitThat waits for ok, failing with what after within.
func awaitThat(t *testing.T, within time.Duration, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(within); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

// On DNS, a kind that carried little on the network is tried again, after
// a while, on its own: where it still goes silent after 40 KiB, the way
// over DNS keeps the session all along, and what is asked is answered;
// where it carries again, 64 KiB having come through it, it takes the
// session. (With nothing learned of what a connection carries; else it may
// take it over short ones: TestDNSIsLeftForShortConnections.)
func TestALittleKindIsTriedAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	b := newLittleBench(t, ctx, 40<<10, config.LearnOff)
	xhttp := b.p.Chains[b.x]

	// XHTTP is tried, carries 40 KiB, and goes silent: DNS keeps the
	// session, and it is noted again as one that carries little. (Where
	// the way over DNS itself fails, as on a slow runner, the kinds behind
	// it are raced after it: a kind may get the session so, not by a
	// proof.)
	awaitThat(t, 2*time.Minute, "XHTTP was not tried again and found to carry little still", func() bool {
		return !b.e.tally(b.network, xhttp, time.Now()).Small.Before(b.before)
	})
	if tl := b.e.tally(b.network, xhttp, time.Now()); !tl.Proven.IsZero() {
		t.Errorf("the kind that carries little took the session after a proof: %+v", tl)
	}
	if a, n := b.answered.Load(), b.asked.Load(); float64(a) < 0.95*float64(n) {
		t.Errorf("while XHTTP was tried, %d of %d asked were answered", a, n)
	}
	t.Logf("tried on its own: %d connections to XHTTP, %d of %d asked answered", b.stingy.made.Load(), b.answered.Load(), b.asked.Load())

	// Now XHTTP carries: it takes the session, on trial.
	b.stingy.after.Store(0)
	awaitThat(t, 150*time.Second, "XHTTP, carrying again, did not take the session", func() bool {
		return strings.Contains(b.e.Status().Chain, "xhttp")
	})
	if tl := b.e.tally(b.network, xhttp, time.Now()); !tl.Proven.After(tl.Small) {
		t.Errorf("XHTTP took the session without a proof: %+v", tl)
	}
}

// The proof's bytes must come over one connection: a session that makes
// its way again once it went silent (after 25 s) would otherwise bring the
// rest over a new connection, and a kind cut after 40 KiB on each would
// pass. The proof given longer than that, here, still fails.
func TestAProofComesOverOneConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	prove := proveFor
	t.Cleanup(func() { proveFor = prove })
	proveFor = time.Minute
	b := newLittleBench(t, ctx, 40<<10, config.LearnAuto)
	xhttp := b.p.Chains[b.x]
	awaitThat(t, 3*time.Minute, "XHTTP was not tried on its own", func() bool {
		tl := b.e.tally(b.network, xhttp, time.Now())
		return !tl.Small.Before(b.before) || !tl.Proven.IsZero()
	})
	if tl := b.e.tally(b.network, xhttp, time.Now()); !tl.Proven.IsZero() {
		t.Errorf("a kind cut after 40 KiB on each connection passed the proof: %+v", tl)
	}
	t.Logf("%d connections to XHTTP", b.stingy.made.Load())
}

// What a connection brings of a kind that fell back, made before the session left it, does not
// bring the kind back before DNS, as it would one that is not on trial: only as much does as
// one on trial must bring, or another proof.
func TestWhatBringsAKindBackThatFellBack(t *testing.T) {
	const network = "wifi 1a2b"
	dns, x := novraChain(t, "noise-kcp", map[string]any{"zone": "t.example.org"}), novraChain(t, "xhttp", map[string]any{"server": "s.example.org:443"})
	chains := []config.Chain{x, dns}
	lost := func(kb uint64) transport.WayNews {
		return transport.WayNews{Lost: true, Counted: true, Received: kb << 10}
	}
	for name, tc := range map[string]struct {
		then   func(e *Engine, at time.Time)
		little bool
	}{
		"100 KB more, stopped again":   {func(e *Engine, at time.Time) { e.noteLostCarried(network, chains, x, lost(100), at) }, true},
		"as much as one on trial must": {func(e *Engine, at time.Time) { e.noteLostCarried(network, chains, x, lost(1025), at) }, false},
		"another proof":                {func(e *Engine, at time.Time) { e.noteProven(network, x, at) }, false},
	} {
		e := New(Config{Network: func() string { return network }})
		at := time.Now().Add(-time.Hour)
		next := func() time.Time { at = at.Add(time.Minute); return at }
		e.noteCarried(network, chains, dns, true, next())
		e.noteCarried(network, chains, x, false, next())
		e.noteProven(network, x, next())
		e.noteLostCarried(network, chains, x, lost(100), next())
		if k := e.kindNoteOf(network, chains, x, at); k.tries != 1 || !k.fell(at) {
			t.Fatalf("%s: it did not fall back: %+v", name, k)
		}
		tc.then(e, next())
		if little, _ := e.carriesLittle(network, chains, x, at); little != tc.little {
			t.Errorf("%s: it carries little %v", name, little)
		}
	}
}

// A kind that takes the session after a proof, and then goes silent after
// 100 KiB, before it carried a megabyte, is back behind DNS: the session
// goes back to DNS, and the kind is tried again only after twice as long
// as the time before. So it is where what a connection carries is not learned.
func TestAKindThatFallsBackWaitsLonger(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	b := newLittleBench(t, ctx, 100<<10, config.LearnOff)
	b.fetching.Store(true)
	xhttp := b.p.Chains[b.x]
	awaitThat(t, 2*time.Minute, "XHTTP, its proof passed, did not take the session", func() bool {
		return strings.Contains(b.e.Status().Chain, "xhttp")
	})
	took := time.Now()
	awaitThat(t, 2*time.Minute, "the session did not go back to DNS when XHTTP went silent after 100 KiB", func() bool {
		st := b.e.Status()
		return st.State == StateConnected && strings.Contains(st.Chain, "dns")
	})
	t.Logf("back on DNS %v after XHTTP took the session", time.Since(took).Round(time.Second))
	now := time.Now()
	k := b.e.kindNoteOf(b.network, b.p.Chains, xhttp, now)
	if k.tries != 1 {
		t.Errorf("the kind fell back %d times, want 1: %+v", k.tries, k)
	}
	// The time before the next try doubles: smallRetry is 0 here, so
	// check it against an hour.
	setKnobs(func() { smallRetry = time.Hour })
	if _, lately := b.e.carriesLittle(b.network, b.p.Chains, xhttp, now.Add(90*time.Minute)); !lately {
		t.Error("90 minutes on, the kind that fell back once is tried again: want two hours")
	}
	if _, lately := b.e.carriesLittle(b.network, b.p.Chains, xhttp, now.Add(2*time.Hour+time.Minute)); lately {
		t.Error("two hours on, the kind is still not tried")
	}
	if little, _ := b.e.carriesLittle(b.network, b.p.Chains, xhttp, now.Add(smallFor+time.Minute)); little {
		t.Error("a day on, the kind is still behind DNS")
	}
	// A fall back a day after the last begins the waits anew.
	b.e.noteCarried(b.network, b.p.Chains, xhttp, false, now.Add(smallFor+time.Hour))
	if k := b.e.kindNoteOf(b.network, b.p.Chains, xhttp, now.Add(smallFor+time.Hour)); k.tries != 0 {
		t.Errorf("a day on, the waits did not begin anew: %d falls back", k.tries)
	}
}

// Where it is learned, the kind that goes silent after 100 KiB keeps the session: it goes
// over short connections, each let go before that, and is not left for the ways over DNS,
// though its connections were lost having brought little; and what is asked is answered.
func TestAKindThatFallsBackGoesOverShortConnections(t *testing.T) {
	if !packetsCounted {
		t.Skip("how many packets a connection carries is not told as on a network here")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	b := newLittleBench(t, ctx, 100<<10, config.LearnAuto)
	b.fetching.Store(true)
	xhttp := b.p.Chains[b.x]
	awaitThat(t, 2*time.Minute, "XHTTP, its proof passed, did not take the session", func() bool {
		return strings.Contains(b.e.Status().Chain, "xhttp")
	})
	awaitThat(t, time.Minute, "the session did not go over short connections once XHTTP went silent after 100 KiB", func() bool {
		_, short := b.e.overShort(b.network, xhttp)
		return short
	})
	since := b.e.Status().Since
	asked, answered, made := b.asked.Load(), b.answered.Load(), b.stingy.made.Load()
	time.Sleep(30 * time.Second)
	if st := b.e.Status(); st.State != StateConnected || !strings.Contains(st.Chain, "xhttp") || !st.Since.Equal(since) {
		t.Errorf("the session did not stay: %s over %s since %v, was %v", st.StateName, st.Chain, st.Since, since)
	}
	if a, n := b.answered.Load()-answered, b.asked.Load()-asked; float64(a) < 0.95*float64(n) {
		t.Errorf("over short connections, %d of %d asked were answered", a, n)
	}
	t.Logf("over short connections: %d of %d asked answered, %d connections", b.answered.Load()-answered, b.asked.Load()-asked, b.stingy.made.Load()-made)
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
	serving(t, srv)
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
	e.noteCarried(network, p.Chains, p.Chains[dns], true, time.Now().Add(-time.Hour))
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
