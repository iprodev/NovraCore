// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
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

// burstWay passes a TCP way to the server, and of each connection, after
// each burst bytes from the server, nothing either way for pause.
func burstWay(t *testing.T, target string, burst *atomic.Int64, pause time.Duration) (addr string, made *atomic.Int64) {
	t.Helper()
	made = &atomic.Int64{}
	return serveTCP(t, func(c net.Conn) {
		s, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer s.Close()
		made.Add(1)
		var mu sync.Mutex
		var until time.Time
		wait := func() {
			mu.Lock()
			d := time.Until(until)
			mu.Unlock()
			time.Sleep(d)
		}
		go func() {
			defer s.Close()
			buf := make([]byte, 16<<10)
			for {
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				wait()
				if _, err := s.Write(buf[:n]); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 16<<10)
		var came int64
		for {
			n, err := s.Read(buf)
			if err != nil {
				return
			}
			wait()
			if _, err := c.Write(buf[:n]); err != nil {
				return
			}
			if came += int64(n); came >= burst.Load() {
				came = 0
				mu.Lock()
				until = time.Now().Add(pause)
				mu.Unlock()
			}
		}
	}), made
}

// deadWay takes connections and never answers on them.
func deadWay(t *testing.T) string {
	t.Helper()
	return serveTCP(t, func(c net.Conn) { io.Copy(io.Discard, c) })
}

// serveWays runs a server with the ways in given and one over DNS, and
// returns the profile of its user's link. Front, if set, is given where the
// one over DNS listens and returns the resolver its clients ask.
func serveWays(t *testing.T, ctx context.Context, front func(at string) string, ways ...server.Inbound) config.Profile {
	t.Helper()
	dir := t.TempDir()
	priv, _, err := server.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := server.NewUser("a")
	if err != nil {
		t.Fatal(err)
	}
	dnsAt := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	resolver := dnsAt
	if front != nil {
		resolver = front(dnsAt)
	}
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: append(ways, server.Inbound{Type: server.InboundDNS, Listen: dnsAt, Zone: "t.example.com", Resolvers: []string{resolver}}),
		Users:    []server.User{user},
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
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- srv.Run(sctx) }()
	t.Cleanup(func() { stop(); <-done })
	time.Sleep(100 * time.Millisecond)
	link, err := srv.UserLink("a")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// loaded is an engine connected with the profile, on a network of which
// nothing is known, over a way not over DNS, with a download all along; got
// is how many bytes that brought. It learns (config.LearnAuto) or not of what
// the network lets a connection carry.
func loaded(t *testing.T, ctx context.Context, p config.Profile, learn string) (e *Engine, got *atomic.Int64) {
	t.Helper()
	echo := serveTCP(t, func(c net.Conn) { io.Copy(c, c) })
	source := serveTCP(t, func(c net.Conn) {
		b := make([]byte, 16<<10)
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	})
	cfg := Config{Registry: builtin.Registry(), Network: func() string { return "wifi:cafe" }}
	if path := os.Getenv("NOVRA_TEST_LOG_FILE"); path != "" {
		if out, err := os.Create(path); err == nil {
			t.Cleanup(func() { out.Close() })
			cfg.Logger = slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
		}
	}
	e = New(cfg)
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { e.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stopEngine(); <-stopped })
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo}
	settings.Discovery.Enabled = false
	settings.Ways.Learn = learn
	if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	awaitThat(t, 40*time.Second, "not connected", func() bool { return e.Status().State == StateConnected })
	if c := e.Status().Chain; strings.Contains(c, "dns") {
		t.Fatalf("connected over %s: the direct way was to connect", c)
	}

	// A download all along, begun again whenever it ends.
	got = new(atomic.Int64)
	lctx, stopLoad := context.WithCancel(ctx)
	t.Cleanup(stopLoad)
	go func() {
		for ; lctx.Err() == nil; time.Sleep(200 * time.Millisecond) {
			conn, err := net.DialTimeout("tcp", e.Status().SOCKS5, time.Second)
			if err != nil {
				continue
			}
			end := context.AfterFunc(lctx, func() { conn.Close() })
			to, _ := transport.ParseAddress(source)
			if socks5.Connect(conn, to) == nil {
				buf := make([]byte, 16<<10)
				for {
					conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
					n, err := conn.Read(buf)
					got.Add(int64(n))
					if err != nil {
						break
					}
				}
			}
			end()
			conn.Close()
		}
	}()
	return e, got
}

// burstingWays is a profile whose one direct kind of way that connects is stopped
// each time its connection carried burst bytes, for 25 s; no other kind comes up at
// all, and DNS works. made is how many connections of it were made.
func burstingWays(t *testing.T, ctx context.Context, burst *atomic.Int64) (p config.Profile, made *atomic.Int64) {
	t.Helper()
	xAt := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	at, made := burstWay(t, xAt, burst, 25*time.Second)
	return serveWays(t, ctx, nil,
		server.Inbound{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t)), Address: deadWay(t), Name: "t.novra.test", Forms: []string{config.FormWhole}},
		server.Inbound{Type: server.InboundXHTTP, Listen: xAt, Address: at, Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
		server.Inbound{Type: server.InboundSSH, Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t)), Address: deadWay(t), User: "ops", Secret: "a-long-enough-secret"},
	), made
}

// A network that stops each connection of the one direct kind of way that
// connects after 200 KB, for 25 s, lets no other kind through at all, and
// lets DNS through; and of which nothing is known. Each is made again as it
// is stopped, and the download goes on over that kind, faster than over DNS.
// Then it stops each after 20 KB: the session is on DNS within a minute, and
// stays there: the kind that connects is not taken again to leave it. (With
// nothing learned of what a connection carries; else it may go on over short
// ones: TestAStoppedKindGoesOnOneWayOrAnother.)
func TestAStoppedKindLeavesTheSessionToDNS(t *testing.T) {
	first, off, most, look := bestFirst, bestOffDNS, bestDNSMax, bestLook
	t.Cleanup(func() {
		setKnobs(func() { bestFirst, bestOffDNS, bestDNSMax, bestLook = first, off, most, look })
	})
	// Leaving DNS is tried after 10 s of it, not 2 minutes.
	setKnobs(func() {
		bestFirst, bestOffDNS, bestDNSMax, bestLook = 10*time.Second, 10*time.Second, 10*time.Second, time.Second
	})
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var burst atomic.Int64
	burst.Store(200 << 10)
	p, made := burstingWays(t, ctx, &burst)

	e, got := loaded(t, ctx, p, config.LearnOff)
	onDNS := func() bool { st := e.Status(); return st.State == StateConnected && strings.Contains(st.Chain, "dns") }
	was := got.Load()
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if st := e.Status(); st.State != StateConnected || onDNS() {
			t.Fatalf("%s, %s, though the kind that connects carries 200 KB each time", st.StateName, st.Chain)
		}
	}
	n := (got.Load() - was) >> 10
	t.Logf("%d KiB came in 40 s over the kind stopped after each 200 KB, %d connections of it made", n, made.Load())
	if n < 1500 {
		t.Errorf("%d KiB came in 40 s over connections made again as each is stopped", n)
	}

	burst.Store(20 << 10)
	began := time.Now()
	awaitThat(t, time.Minute, "not on DNS a minute after the direct way began to carry little", onDNS)
	t.Logf("on DNS %v after that", time.Since(began).Round(100*time.Millisecond))

	was, ways := got.Load(), made.Load()
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if !onDNS() {
			st := e.Status()
			t.Fatalf("off DNS: %s, %s", st.StateName, st.Chain)
		}
	}
	if n := made.Load() - ways; n > 0 {
		t.Errorf("the stopped kind was made %d times more while on DNS", n)
	}
	if n := (got.Load() - was) >> 10; n < 100 {
		t.Errorf("%d KiB came in 45 s on DNS", n)
	}
}

// The same with what is learned of it, on such a network: once each connection
// is stopped after 20 KB the download goes on, over short connections or over DNS.
func TestAStoppedKindGoesOnOneWayOrAnother(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	var burst atomic.Int64
	burst.Store(200 << 10)
	p, made := burstingWays(t, ctx, &burst)
	e, got := loaded(t, ctx, p, config.LearnAuto)
	time.Sleep(15 * time.Second)
	t.Logf("%d KiB came in 15 s, over %d connections", got.Load()>>10, made.Load())
	burst.Store(20 << 10)
	time.Sleep(45 * time.Second) // within a minute, as with nothing learned
	was := got.Load()
	time.Sleep(15 * time.Second)
	n := (got.Load() - was) >> 10
	st := e.Status()
	t.Logf("over %s, %d KiB came in 15 s then", st.Chain, n)
	if n < 30 {
		t.Errorf("%s, %s: %d KiB came in 15 s, 45 s after each connection began to carry little", st.StateName, st.Chain, n)
	}
}

// stallWay passes a TCP way to the server; while the switch it returns is
// on, what it carries waits, and goes on once it is off: as a connection's
// packets, sent again until they arrive.
func stallWay(t *testing.T, target string, stalled *atomic.Bool) (addr string, made *atomic.Int64) {
	t.Helper()
	made = &atomic.Int64{}
	return serveTCP(t, func(c net.Conn) {
		s, err := net.Dial("tcp", target)
		if err != nil {
			return
		}
		defer s.Close()
		made.Add(1)
		pass := func(to, from net.Conn) {
			defer to.Close()
			buf := make([]byte, 16<<10)
			for {
				n, err := from.Read(buf)
				if err != nil {
					return
				}
				for stalled.Load() {
					time.Sleep(20 * time.Millisecond)
				}
				if _, err := to.Write(buf[:n]); err != nil {
					return
				}
			}
		}
		go pass(s, c)
		pass(c, s)
	}), made
}

// stallResolver passes queries on to the server at upstream, and drops all
// while the switch is on.
func stallResolver(t *testing.T, upstream string, stalled *atomic.Bool) string {
	t.Helper()
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := front.ReadFrom(buf)
			if err != nil {
				return
			}
			if stalled.Load() {
				continue
			}
			query := append([]byte(nil), buf[:n]...)
			go func() {
				back, err := net.Dial("udp", upstream)
				if err != nil {
					return
				}
				defer back.Close()
				back.Write(query)
				back.SetReadDeadline(time.Now().Add(5 * time.Second))
				resp := make([]byte, 4096)
				if n, err := back.Read(resp); err == nil && !stalled.Load() {
					front.WriteTo(resp[:n], from)
				}
			}()
		}
	}()
	return front.LocalAddr().String()
}

// A line that stalls whole and lets DNS through first, what the direct way
// had sent arriving some seconds later, as TCP sends it again: the session
// stays on the direct way, which nothing is counted against.
func TestAStalledLineDoesNotSendTheSessionToDNS(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var line, tcp atomic.Bool
	at := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	way, _ := stallWay(t, at, &tcp)
	p := serveWays(t, ctx, func(at string) string { return stallResolver(t, at, &line) },
		server.Inbound{Type: server.InboundXHTTP, Listen: at, Address: way, Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
		server.Inbound{Type: server.InboundSSH, Listen: fmt.Sprintf("127.0.0.1:%d", freePort(t)), Address: deadWay(t), User: "ops", Secret: "a-long-enough-secret"},
	)
	e, _ := loaded(t, ctx, p, config.LearnAuto)
	time.Sleep(3 * time.Second)
	line.Store(true)
	tcp.Store(true)
	time.Sleep(12 * time.Second)
	line.Store(false)
	time.Sleep(4 * time.Second)
	tcp.Store(false)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if st := e.Status(); strings.Contains(st.Chain, "dns") {
			t.Fatalf("the session went to %s for a line that stalled", st.Chain)
		}
	}
	if rests := e.steady.kindRests("wifi:cafe", p.Chains[0], time.Now()); rests {
		t.Error("the direct way's kind rests")
	}
}
