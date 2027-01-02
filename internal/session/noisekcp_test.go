// SPDX-License-Identifier: AGPL-3.0-or-later

package session_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

const zone = "t.example.com"

// startServer runs a DNS tunnel server whose streams echo their input.
func startServer(t *testing.T, gate session.Gate) (addr string, public []byte) {
	t.Helper()
	return startServerWith(t, gate, nil, new(atomic.Bool))
}

// muted is a server's packets, all lost while mute is on.
type muted struct {
	transport.DrawerFor
	mute *atomic.Bool
}

func (m muted) DrawFor(to net.Addr, src transport.Source) {
	if src != nil {
		src = mutedSource{src, m.mute}
	}
	m.DrawerFor.DrawFor(to, src)
}

type mutedSource struct {
	transport.Source
	mute *atomic.Bool
}

func (m mutedSource) Next(room int, anyway bool) []byte {
	p := m.Source.Next(room, anyway)
	if m.mute.Load() {
		return nil
	}
	return p
}

// startServerWith is startServer whose sessions may move, where they are
// given, and send nothing while mute is on: its answers to the queries are
// then empty.
func startServerWith(t *testing.T, gate session.Gate, sessions *session.Sessions, mute *atomic.Bool) (addr string, public []byte) {
	t.Helper()
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	z, _ := dnswire.ParseZone(zone)
	srv, err := dnswire.NewServer(conn, dnswire.ServerConfig{Zone: z, Profile: dnswire.Native, ResponseDelay: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); srv.Serve(ctx) }()
	go func() {
		defer wg.Done()
		cfg := session.ServerConfig{PrivateKey: priv, Gate: gate, MTU: srv.MaxPacketSize(), Sessions: sessions}
		session.Serve(ctx, muted{srv.Sessions(), mute}, cfg, func(_ context.Context, c net.Conn) { io.Copy(c, c) })
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	return conn.LocalAddr().String(), pub
}

func newClient(t *testing.T, addr string, options map[string]any) transport.Tunneler {
	t.Helper()
	return newClientIn(t, addr, options, transport.Env{})
}

func newClientIn(t *testing.T, addr string, options map[string]any, env transport.Env) transport.Tunneler {
	t.Helper()
	ctx := context.Background()
	opts := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

	// A rate the test need not wait on: the session is what is tested.
	c, err := carrier.DNSSpec.New(ctx, env, nil, opts(map[string]any{"resolvers": []string{addr}, "rate_limit": 500}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := dnswire.StageSpec.New(ctx, env, c, opts(map[string]any{"zone": zone, "profile": "native"}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := session.NoiseKCPSpec.New(ctx, env, w, opts(options))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.(transport.Tunneler)
}

// book is a gate for tests: users by public key, each with a reason, and
// what each admitted session carried.
type book struct {
	mu      sync.Mutex
	users   map[string]noise.Refusal
	keyless bool
	in, out map[string]int
	cut     chan struct{}
	open    int
}

func newBook() *book {
	return &book{users: map[string]noise.Refusal{}, in: map[string]int{}, out: map[string]int{}, cut: make(chan struct{})}
}

func (b *book) gate(user []byte, _ session.Hello) (*session.Pass, noise.Refusal, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	name := "keyless"
	if user != nil {
		name = noise.FormatKey(user)
		r, ok := b.users[name]
		if !ok {
			return nil, 0, false
		}
		if r != noise.Admitted {
			return nil, r, true
		}
	} else if !b.keyless {
		return nil, 0, false
	}
	b.open++
	return &session.Pass{
		Count: func(in, out int) {
			b.mu.Lock()
			b.in[name] += in
			b.out[name] += out
			b.mu.Unlock()
		},
		Cut:   b.cut,
		Done:  func() { b.mu.Lock(); b.open--; b.mu.Unlock() },
		Value: name,
	}, noise.Admitted, true
}

func TestStreamsOverDNS(t *testing.T) {
	b := newBook()
	userPriv, userPub, _ := noise.GenerateKey()
	b.users[noise.FormatKey(userPub)] = noise.Admitted
	b.keyless = true
	addr, key := startServer(t, b.gate)

	cases := map[string]map[string]any{
		"with a user key": {"server_key": noise.FormatKey(key), "user_key": noise.FormatKey(userPriv)},
		// Links made before users existed name the protocol and carry no
		// user key.
		"without one": {"server_key": noise.FormatKey(key), "protocol": "novra"},
	}
	for name, options := range cases {
		t.Run(name, func(t *testing.T) {
			client := newClient(t, addr, options)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var wg sync.WaitGroup
			errs := make(chan error, 4)
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errs <- echo(ctx, client, bytes.Repeat([]byte{byte('a' + i)}, 16<<10))
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, name := range []string{noise.FormatKey(userPub), "keyless"} {
		// 64 KiB each way, and smux's few bytes of framing.
		if b.in[name] < 64<<10 || b.in[name] > 70<<10 || b.out[name] < 64<<10 || b.out[name] > 70<<10 {
			t.Errorf("%.8s: counted %d in, %d out, want a little over %d", name, b.in[name], b.out[name], 64<<10)
		}
	}
}

func TestWhoIsTurnedAwayOverDNS(t *testing.T) {
	b := newBook()
	refusedPriv, refusedPub, _ := noise.GenerateKey()
	b.users[noise.FormatKey(refusedPub)] = noise.UsedUp
	strangerPriv, _, _ := noise.GenerateKey()
	addr, key := startServer(t, b.gate)
	_, otherKey, _ := noise.GenerateKey()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := newClient(t, addr, map[string]any{"server_key": noise.FormatKey(key), "user_key": noise.FormatKey(refusedPriv)})
	_, err := client.OpenStream(ctx)
	var refused *noise.RefusedError
	if !errors.As(err, &refused) || refused.Reason != noise.UsedUp {
		t.Fatalf("a user whose traffic is used up got %v", err)
	}

	for name, options := range map[string]map[string]any{
		"a stranger":           {"server_key": noise.FormatKey(key), "user_key": noise.FormatKey(strangerPriv)},
		"no key, none let in":  {"server_key": noise.FormatKey(key)},
		"another server's key": {"server_key": noise.FormatKey(otherKey), "user_key": noise.FormatKey(refusedPriv)},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := newClient(t, addr, options).OpenStream(ctx)
		cancel()
		if err == nil || errors.As(err, &refused) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Answers to the queries that bring nothing of the session's are no word of
// its server: the way is then heard no later than its last packet, by which
// the engine tells a way that answers from one to be given up.
func TestEmptyAnswersAreNoWordOfTheServer(t *testing.T) {
	b := newBook()
	userPriv, userPub, _ := noise.GenerateKey()
	b.users[noise.FormatKey(userPub)] = noise.Admitted
	var mute atomic.Bool
	addr, key := startServerWith(t, b.gate, session.NewSessions(), &mute)
	client := newClient(t, addr, map[string]any{"server_key": noise.FormatKey(key), "user_key": noise.FormatKey(userPriv)})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := echo(ctx, client, []byte("a word")); err != nil {
		t.Fatal(err)
	}
	heard := client.(interface{ Heard() time.Time }).Heard
	if since := time.Since(heard()); since > 5*time.Second {
		t.Fatalf("heard %v ago, just after an echo", since)
	}
	mute.Store(true)
	time.Sleep(time.Second) // what is on its way comes
	last := heard()
	time.Sleep(6 * time.Second)
	if now := heard(); now.After(last) {
		t.Errorf("heard again %v later, though every answer was empty", now.Sub(last))
	}
	mute.Store(false)
	for deadline := time.Now().Add(10 * time.Second); !heard().After(last); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("not heard again once the answers brought packets: the queries stopped")
		}
	}
}

func TestACutEndsTheSession(t *testing.T) {
	b := newBook()
	userPriv, userPub, _ := noise.GenerateKey()
	b.users[noise.FormatKey(userPub)] = noise.Admitted
	addr, key := startServer(t, b.gate)
	client := newClient(t, addr, map[string]any{"server_key": noise.FormatKey(key), "user_key": noise.FormatKey(userPriv)})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	close(b.cut)
	if _, err := stream.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stream of a cut session went on")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		b.mu.Lock()
		open := b.open
		b.mu.Unlock()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sessions still open after the cut", open)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestOldOptions(t *testing.T) {
	_, key, _ := noise.GenerateKey()
	for options, want := range map[string]string{
		`{"server_key":"` + noise.FormatKey(key) + `","protocol":"dnstt"}`: "no longer spoken",
		`{"server_key":"` + noise.FormatKey(key) + `","user_key":"00"}`:    "user_key",
	} {
		_, err := session.NoiseKCPSpec.New(context.Background(), transport.Env{}, linkerStub{}, json.RawMessage(options))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want an error naming %q", options, err, want)
		}
	}
}

type linkerStub struct{}

func (linkerStub) Name() string                       { return "stub" }
func (linkerStub) Close() error                       { return nil }
func (linkerStub) Capabilities() transport.Capability { return transport.CapLink }
func (linkerStub) OpenLink(context.Context) (net.PacketConn, error) {
	return nil, errors.New("stub")
}

func echo(ctx context.Context, client transport.Tunneler, payload []byte) error {
	stream, err := client.OpenStream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	if dl, ok := ctx.Deadline(); ok {
		stream.SetDeadline(dl)
	}
	go stream.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo differs")
	}
	return nil
}

// lockedLog is a log buffer the session's goroutines may write to.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func TestTheClosingOfADNSWaysKCPIsLogged(t *testing.T) {
	b := newBook()
	b.keyless = true
	addr, key := startServer(t, b.gate)
	var log lockedLog
	env := transport.Env{Logger: slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelInfo}))}
	client := newClientIn(t, addr, map[string]any{"server_key": noise.FormatKey(key)}, env)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stream, err := client.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := stream.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(stream, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), "KCP connection of a DNS way closed") {
		t.Fatalf("said closed while open:\n%s", log.String())
	}
	client.(io.Closer).Close()
	client.(io.Closer).Close()
	said := strings.Count(log.String(), "KCP connection of a DNS way closed")
	if said != 1 {
		t.Fatalf("said closed %d times:\n%s", said, log.String())
	}
	if !strings.Contains(log.String(), " conv=") || !strings.Contains(log.String(), " lived=") {
		t.Fatalf("the line lacks the conv or its age:\n%s", log.String())
	}
}
