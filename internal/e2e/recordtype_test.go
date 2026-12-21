// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/server"
)

// typedResolver is a resolver in front of the tunnel's server: it passes
// queries on, delay later each way, but those of the types it is told to
// drop.
type typedResolver struct {
	front   *net.UDPConn
	delay   time.Duration
	txt     atomic.Bool // drop TXT
	aaaa    atomic.Bool // drop AAAA
	queries atomic.Int64

	mu    sync.Mutex
	backs map[string]*net.UDPConn
}

func newTypedResolver(t *testing.T, upstream *net.UDPAddr, delay time.Duration) *typedResolver {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &typedResolver{front: front, delay: delay, backs: map[string]*net.UDPConn{}}
	t.Cleanup(func() {
		front.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, b := range r.backs {
			b.Close()
		}
	})
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			if _, err := p.Start(buf[:n]); err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil || q.Type == dnsmessage.TypeTXT && r.txt.Load() || q.Type == dnsmessage.TypeAAAA && r.aaaa.Load() {
				continue
			}
			r.queries.Add(1)
			back := r.back(from, upstream)
			if back == nil {
				continue
			}
			query := append([]byte(nil), buf[:n]...)
			time.AfterFunc(r.delay, func() { back.Write(query) })
		}
	}()
	return r
}

// back is the socket the queries of the client at from go on from.
func (r *typedResolver) back(from *net.UDPAddr, upstream *net.UDPAddr) *net.UDPConn {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b := r.backs[from.String()]; b != nil {
		return b
	}
	b, err := net.DialUDP("udp", nil, upstream)
	if err != nil {
		return nil
	}
	r.backs[from.String()] = b
	go func() {
		defer func() {
			b.Close()
			r.mu.Lock()
			delete(r.backs, from.String())
			r.mu.Unlock()
		}()
		buf := make([]byte, 4096)
		for {
			b.SetReadDeadline(time.Now().Add(20 * time.Second))
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			resp := append([]byte(nil), buf[:n]...)
			time.AfterFunc(r.delay, func() { r.front.WriteToUDP(resp, from) })
		}
	}()
	return b
}

func (r *typedResolver) addr() string { return r.front.LocalAddr().String() }

// dnsUserServer is a server whose one inbound is DNS, with a user, whose
// session can move; it returns the user's chain over DNS and its address.
func dnsUserServer(t *testing.T, ctx context.Context) (config.Chain, *net.UDPAddr) {
	t.Helper()
	dir := t.TempDir()
	priv, _, err := server.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	at := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: loopbackPort(t)}
	user, err := server.NewUser("a")
	if err != nil {
		t.Fatal(err)
	}
	f := &server.File{Exit: server.Exit{AllowPrivate: true}, Users: []server.User{user}, State: "state.json",
		Inbounds: []server.Inbound{{Type: server.InboundDNS, Listen: at.String(), Zone: zone, Resolvers: []string{at.String()}}}}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	var log *slog.Logger
	if os.Getenv("NOVRA_TEST_LOG") != "" {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})).With("end", "server")
	}
	s, err := server.Open(path, log)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(sctx) }()
	t.Cleanup(func() { stop(); <-done })
	link, err := s.UserLink("a")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range p.Chains {
		if c.OverDNS() {
			return c, at
		}
	}
	t.Fatal("the link has no way over DNS")
	return config.Chain{}, nil
}

// meter reads what comes on a connection and says how many bytes came in
// each second since it began.
type meter struct {
	began time.Time
	mu    sync.Mutex
	secs  []int
	last  time.Time
}

func meterOf(c io.Reader) *meter {
	m := &meter{began: time.Now()}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				m.mu.Lock()
				s := int(time.Since(m.began) / time.Second)
				for len(m.secs) <= s {
					m.secs = append(m.secs, 0)
				}
				m.secs[s] += n
				m.last = time.Now()
				m.mu.Unlock()
			}
			if err != nil {
				return
			}
		}
	}()
	return m
}

// from is the bytes that came in each second, from second s on.
func (m *meter) from(s int) []int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s >= len(m.secs) {
		return nil
	}
	return append([]int(nil), m.secs[s:]...)
}

// endless serves bytes without end to whoever connects.
func endless(t *testing.T) string {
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
			go func() {
				defer c.Close()
				b := make([]byte, 16<<10)
				for {
					if _, err := c.Write(b); err != nil {
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// A DNS way is made while its resolvers let TXT through, and the server
// sizes its packets by that. When the resolvers stop letting TXT through,
// no answer has room for those packets: the app makes another connection
// over DNS, sized for the types they carry now, for the same session, and
// a download under way goes on. So it does when AAAA is blocked after it.
func TestADownloadOutlivesItsRecordType(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	c, at := dnsUserServer(t, ctx)
	a, b := newTypedResolver(t, at, 50*time.Millisecond), newTypedResolver(t, at, 50*time.Millisecond)
	c, err := discover.WithResolvers(c, []string{a.addr(), b.addr()})
	if err != nil {
		t.Fatal(err)
	}
	wire := withOptions(t, *c.Wire, map[string]any{"record": "auto"}) // as the app asks
	c.Wire = &wire
	level := slog.LevelInfo
	if os.Getenv("NOVRA_TEST_LOG") != "" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	ch, err := chain.Build(ctx, builtin.Registry(), transport.Env{Logger: log, Keep: transport.NewKeeper()}, c)
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	dialer, err := ch.Dialer()
	if err != nil {
		t.Fatal(err)
	}
	dst, err := transport.ParseAddress(endless(t))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialer.DialStream(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	m := meterOf(conn)
	time.Sleep(time.Until(m.began.Add(6 * time.Second)))
	n := 0
	for _, kb := range m.from(0) {
		n += kb >> 10
	}
	if n < 50 {
		t.Fatalf("the download brought %d KiB before TXT was blocked: nothing was tried", n)
	}
	// blocked says what the download brought once a type was blocked, at
	// second at: something again within 10 s, and at least the KiB given
	// in the 15 s after.
	blocked := func(what string, at, least int) {
		const back = 10
		time.Sleep(time.Until(m.began.Add(time.Duration(at+back+15) * time.Second)))
		secs := m.from(at)
		t.Logf("KiB in each second from when %s was blocked: %v", what, kib(secs))
		sum := func(from, to int) (n int) {
			for i := from; i < min(to, len(secs)); i++ {
				n += secs[i]
			}
			return n
		}
		// The first second may still bring what was on its way.
		if sum(1, back) == 0 {
			t.Errorf("nothing came within %d s of %s being blocked", back, what)
		}
		if n := sum(back, back+15) >> 10; n < least {
			t.Errorf("%d KiB came in the 15 s after that: the download did not go on", n)
		}
	}
	a.txt.Store(true)
	b.txt.Store(true)
	blocked("TXT", 6, 100)
	a.aaaa.Store(true)
	b.aaaa.Store(true)
	blocked("AAAA too", 31, 25)
}

func kib(b []int) []int {
	out := make([]int, len(b))
	for i, n := range b {
		out[i] = n >> 10
	}
	return out
}
