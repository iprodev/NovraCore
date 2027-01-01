// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// registryOf returns a registry with the direct carrier and the stand-in
// exits of a test.
func registryOf(t *testing.T, w *testpeer.Exits) *transport.Registry {
	t.Helper()
	reg := transport.NewRegistry()
	for _, spec := range []transport.Spec{carrier.DirectSpec, w.Spec()} {
		if err := reg.Register(spec); err != nil {
			t.Fatal(err)
		}
	}
	return reg
}

// profileOf returns a profile with one chain for each name.
func profileOf(names ...string) config.Profile {
	return testpeer.ExitsProfile("test", names...)
}

// settingsFor returns settings for tests: a proxy on a port of the
// system's choosing, and a health check to a name the fake exits answer.
func settingsFor() config.Settings {
	s := config.DefaultSettings()
	s.SOCKS5.Listen = "127.0.0.1:0"
	s.Health.Targets = []string{"health.test:443"}
	return s
}

// memoryOf is a Memory in a map.
type memoryOf struct {
	mu   sync.Mutex
	m    map[string]string
	said []string
}

func (m *memoryOf) Recall(profile, network string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.m[profile+"@"+network]
}

func (m *memoryOf) Remember(profile, network, chain string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.m == nil {
		m.m = map[string]string{}
	}
	m.m[profile+"@"+network] = chain
	m.said = append(m.said, profile+"@"+network+"="+chain)
	return nil
}

// running starts an engine for a test, with waits cut short, and stops it
// when the test ends.
func running(t *testing.T, w *testpeer.Exits, change func(*Config)) *Engine {
	t.Helper()
	cfg := Config{Registry: registryOf(t, w), Network: func() string { return "net-1" }}
	if change != nil {
		change(&cfg)
	}
	e := New(cfg)
	e.retryFirst, e.recheckAfter, e.probeTimeout = 20*time.Millisecond, 20*time.Millisecond, 200*time.Millisecond
	e.healthInterval = 80 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("the engine did not stop")
		}
		if n := w.Open(); n != 0 {
			t.Errorf("%d stages were left open", n)
		}
	})
	return e
}

// await waits for the engine to be in a state, and returns its status.
func await(t *testing.T, e *Engine, want State) Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s := e.Status()
		if s.State == want {
			return s
		}
		if time.Now().After(deadline) {
			t.Fatalf("the engine is %s (%s), not %s", s.State, s.Error, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// throughProxy opens a stream to dst through a SOCKS5 proxy and returns
// it, or the reply code the proxy refused with.
func throughProxy(t *testing.T, proxy, dst string) (net.Conn, byte) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	host, port, _ := strings.Cut(dst, ":")
	var p uint16
	fmt.Sscan(port, &p)
	request := []byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}
	request = append(request, host...)
	request = append(request, byte(p>>8), byte(p))
	conn.Write(request)
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		t.Fatalf("the proxy's answer: %v", err)
	}
	if reply[3] != 0 {
		conn.Close()
		return nil, reply[3]
	}
	return conn, 0
}

func TestConnectAndDisconnect(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	if s := e.Status(); s.State != StateIdle || s.StateName != "idle" || s.Profile != "" {
		t.Fatalf("a new engine: %+v", s)
	}

	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	if s.Profile != "test" || s.Name != "Test" || s.Chain != "fake-a > direct" || s.Network != "net-1" || s.Error != "" || s.SOCKS5 == "" {
		t.Errorf("connected: %+v", s)
	}

	// Applications reach the far end through the proxy, and are counted.
	conn, code := throughProxy(t, s.SOCKS5, "echo.test:80")
	if conn == nil {
		t.Fatalf("the proxy refused with %d", code)
	}
	message := bytes.Repeat([]byte("novra "), 500)
	go conn.Write(message)
	got := make([]byte, len(message))
	if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, message) {
		t.Fatalf("the echo: %v", err)
	}
	conn.Close()
	if _, code := throughProxy(t, s.SOCKS5, "refused.test:80"); code != byte(transport.DialConnectionRefused) {
		t.Errorf("a refusal at the far end came back as %d", code)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s = e.Status(); s.BytesSent != uint64(len(message)) || s.BytesReceived != uint64(len(message)); s = e.Status() {
		if time.Now().After(deadline) {
			t.Fatalf("counters: %+v", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// One stream opened and one refused. The streams the engine opens
	// itself, to see that the chain carries traffic, are not counted.
	if s.StreamsOpened != 1 || s.StreamsFailed != 1 {
		t.Errorf("streams: %d opened, %d failed", s.StreamsOpened, s.StreamsFailed)
	}

	proxy := s.SOCKS5
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	// Disconnect returns when it is done: idle, the proxy gone, the
	// chain closed.
	if s := e.Status(); s.State != StateIdle || s.Profile != "" || s.Chain != "" || s.SOCKS5 != "" {
		t.Errorf("after disconnecting: %+v", s)
	}
	if conn, err := net.DialTimeout("tcp", proxy, time.Second); err == nil {
		conn.Close()
		t.Error("the proxy still listens")
	}
	if n := w.Open(); n != 0 {
		t.Errorf("%d stages are open", n)
	}
	if err := e.Disconnect(ctx); !errors.Is(err, ErrInvalidTransition) {
		t.Errorf("disconnecting what is idle: %v", err)
	}

	// And it connects again, with the counters at zero.
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.BytesSent != 0 || s.StreamsFailed != 0 {
		t.Errorf("counters of a new connection: %+v", s)
	}

	// What is not a profile or not settings is not taken.
	if err := e.Connect(ctx, config.Profile{}, settingsFor(), ConnectOptions{}); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("no profile: %v", err)
	}
	if err := e.Connect(ctx, profileOf("a"), config.Settings{}, ConnectOptions{}); !errors.Is(err, config.ErrInvalid) {
		t.Errorf("no settings: %v", err)
	}
}

// The chain that connected is tried first the next time, on the network it
// connected on; the others follow in the profile's order.
func TestTheChainThatConnectedIsTriedFirst(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	memory := &memoryOf{}
	network := "net-1"
	e := running(t, w, func(c *Config) {
		c.Memory = memory
		c.Network = func() string { return network }
	})
	p := profileOf("a", "b", "c")
	connect := func(want string) {
		t.Helper()
		if err := e.Connect(ctx, p, settingsFor(), ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		if s := await(t, e, StateConnected); s.Chain != "fake-"+want+" > direct" {
			t.Fatalf("connected over %s, want %s", s.Chain, want)
		}
	}
	again := func() {
		t.Helper()
		if err := e.Disconnect(ctx); err != nil {
			t.Fatal(err)
		}
	}

	// The first time, in the profile's order: a fails, b connects.
	w.Break("a", true)
	connect("b")
	if got := w.Builds(); got != "a b" {
		t.Errorf("built %q", got)
	}
	if want := "test@net-1=" + p.Chains[1].Digest(); len(memory.said) != 1 || memory.said[0] != want {
		t.Errorf("remembered %v, want %s", memory.said, want)
	}
	// The second time, b at once, though a is first in the profile and
	// works again.
	again()
	w.Break("a", false)
	connect("b")
	if got := w.Builds(); got != "b" {
		t.Errorf("built %q", got)
	}
	// When what is remembered fails, the others: c, nothing known of
	// it, before a, which failed on this network lately (fresh.go); and
	// what connects then is what is remembered.
	again()
	w.Break("b", true)
	w.Break("a", true)
	connect("c")
	if got := w.Builds(); got != "b c" {
		t.Errorf("built %q", got)
	}
	again()
	connect("c")
	if got := w.Builds(); got != "c" {
		t.Errorf("built %q", got)
	}
	// Another network has a memory of its own, and starts from the
	// profile's order.
	again()
	network = "net-2"
	w.Break("a", false)
	connect("a")
	if got := w.Builds(); got != "a" {
		t.Errorf("on another network, built %q", got)
	}
	again()
	network = "net-1"
	connect("c")
	// The same chains in another order are the same chains.
	again()
	turned := profileOf("b", "a", "c")
	if err := e.Connect(ctx, turned, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Chain != "fake-c > direct" {
		t.Errorf("with the profile turned round, connected over %s", s.Chain)
	}
	if !reflect.DeepEqual(order(turned.Chains, turned.Chains[2].Digest()), []int{2, 0, 1}) ||
		!reflect.DeepEqual(order(turned.Chains, "nothing"), []int{0, 1, 2}) || !reflect.DeepEqual(order(turned.Chains, ""), []int{0, 1, 2}) {
		t.Error("the order of chains")
	}

	// A way the user turned off is not tried, even where it was the one
	// that connected; turned on again, it is the same way, remembered.
	again()
	off := profileOf("b", "a", "c")
	off.Chains[2].Off = true
	if off.Chains[2].Digest() != turned.Chains[2].Digest() {
		t.Error("turning a way off changed its digest")
	}
	if !reflect.DeepEqual(order(off.Chains, off.Chains[2].Digest()), []int{0, 1}) {
		t.Errorf("order with a way off: %v", order(off.Chains, off.Chains[2].Digest()))
	}
	w.Break("b", true)
	w.Builds()
	if err := e.Connect(ctx, off, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Chain != "fake-a > direct" {
		t.Errorf("with c turned off, connected over %s", s.Chain)
	}
	if got := w.Builds(); got != "b a" {
		t.Errorf("built %q: a way turned off was tried, or the others not in order", got)
	}
	w.Break("b", false)
}

// profileHolding returns a profile with a chain for each name, each a
// fake exit on the direct carrier that holds what holds names for it.
func profileHolding(holds map[string][]string, names ...string) config.Profile {
	p := profileOf(names...)
	for i, name := range names {
		options, _ := json.Marshal(map[string]any{"type": "fake", "name": name, "holds": holds[name]})
		p.Chains[i].Exit.Options = options
	}
	return p
}

// openAfterAWhile waits for the stand-in exits that are open to be n: what
// lost a race is closed soon after, not at once.
func openAfterAWhile(t *testing.T, w *testpeer.Exits, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for w.Open() != n {
		if time.Now().After(deadline) {
			t.Fatalf("%d exits are open, not %d", w.Open(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A chain that takes long has the next started beside it; the one that
// connects first is kept and remembered, and the other is called off,
// closed, and not counted as a failure.
func TestChainsAreRaced(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	memory := &memoryOf{}
	var logged lockedBuffer
	e := running(t, w, func(c *Config) {
		c.Memory = memory
		c.Logger = slog.New(slog.NewTextHandler(&logged, nil))
	})
	e.raceAfter = 30 * time.Millisecond
	e.probeTimeout = 5 * time.Second

	w.Silence("a", true)
	p := profileOf("a", "b")
	if err := e.Connect(ctx, p, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if s := await(t, e, StateConnected); s.Chain != "fake-b > direct" {
		t.Fatalf("connected over %s", s.Chain)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("connecting took %v: the silent chain was waited for", took)
	}
	openAfterAWhile(t, w, 1)
	if got := w.Builds(); got != "a b" {
		t.Errorf("built %q", got)
	}
	if want := "test@net-1=" + p.Chains[1].Digest(); len(memory.said) != 1 || memory.said[0] != want {
		t.Errorf("remembered %v, want %s", memory.said, want)
	}
	if text := logged.String(); strings.Contains(text, "chain failed") {
		t.Errorf("a chain that was called off was logged as failed:\n%s", text)
	}
	// It carries.
	conn, code := throughProxy(t, e.Status().SOCKS5, "echo.test:80")
	if code != 0 {
		t.Fatalf("through the chain that won: %d", code)
	}
	conn.Close()

	// The next time, the one that won is tried first, and alone.
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(ctx, p, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	time.Sleep(100 * time.Millisecond)
	if got := w.Builds(); got != "b" {
		t.Errorf("built %q", got)
	}
}

// Chains that hold the same, as the WARP exits of one device do, are not
// tried together: another starts in the place of the one that waits, and
// that one starts when the attempt in its way has ended.
func TestChainsThatHoldTheSameAreNotRaced(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, func(c *Config) { c.Memory = &memoryOf{} })
	e.raceAfter = 30 * time.Millisecond

	// a and b hold the device; c is a chain of another kind. a and c
	// carry nothing, so a fails when its check gives up, and b, started
	// then, connects.
	w.Silence("a", true)
	w.Silence("c", true)
	p := profileHolding(map[string][]string{"a": {"device"}, "b": {"device"}}, "a", "b", "c")
	if err := e.Connect(ctx, p, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Chain != "fake-b > direct" {
		t.Fatalf("connected over %s", s.Chain)
	}
	openAfterAWhile(t, w, 1)
	if got := w.Builds(); got != "a c b" {
		t.Errorf("built %q", got)
	}
	if clashes := w.Clashes(); len(clashes) != 0 {
		t.Errorf("held together: %v", clashes)
	}

	// When every chain fails, the reasons are in the order the chains
	// were to be tried: b, which connected last, first; then c, nothing
	// known of it (its attempt was called off when b connected), before
	// a, which failed here lately (fresh.go).
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	w.Silence("b", true)
	if err := e.Connect(ctx, p, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateFailed)
	reasons := regexp.MustCompile(`chain \d`).FindAllString(s.Error, -1)
	if !reflect.DeepEqual(reasons, []string{"chain 1", "chain 2", "chain 0"}) {
		t.Errorf("the reasons: %s", s.Error)
	}
	if clashes := w.Clashes(); len(clashes) != 0 {
		t.Errorf("held together: %v", clashes)
	}
}

// While it connects, the status says which chains are being tried, which
// is what an app shows; once connected, only the one in use.
func TestTheStatusSaysWhatIsTried(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.raceAfter = 30 * time.Millisecond
	sub := e.Subscribe()
	defer sub.Cancel()

	// a and b hold the same, as the ways to one WARP device do: b is
	// tried once a has failed; c, of another kind, beside a.
	w.Silence("a", true)
	w.Silence("c", true)
	p := profileHolding(map[string][]string{"a": {"device"}, "b": {"device"}}, "a", "b", "c")
	if err := e.Connect(ctx, p, settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	// The fake exits are all of one type, so the chains read alike; how
	// many are tried says which: a, then a and c, then c alone when a
	// failed, then c and b.
	var seen []int
	for {
		u := <-sub.C
		if u.Status == nil {
			continue
		}
		if u.Status.State == StateConnected {
			if u.Status.Chain != "fake-b > direct" || u.Status.Trying != nil {
				t.Errorf("connected: %+v", u.Status)
			}
			break
		}
		for _, text := range u.Status.Trying {
			if text != "fake > direct" {
				t.Errorf("trying %q", text)
			}
		}
		if n := len(u.Status.Trying); len(seen) == 0 || seen[len(seen)-1] != n {
			seen = append(seen, n)
		}
	}
	if want := []int{0, 1, 2, 1, 2}; !reflect.DeepEqual(seen[:min(len(seen), len(want))], want) {
		t.Errorf("how many were tried, as the status said: %v", seen)
	}
	if s := e.Status(); s.Trying != nil {
		t.Errorf("connected, and still trying %v", s.Trying)
	}
	openAfterAWhile(t, w, 1)
}

// A race waits for every attempt of the race before it to end, those that
// lost included, so that what they hold is free.
func TestARaceWaitsForTheOneBefore(t *testing.T) {
	e := New(Config{})
	e.raceAfter = 10 * time.Millisecond
	s := &session{}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	defer s.cancel()
	stand := func() *chain.Chain {
		ch, err := chain.Build(context.Background(), registryOf(t, testpeer.NewExits()), transport.Env{}, profileOf("x").Chains[0])
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}

	// The first race: 0 holds on after it is called off, until let go;
	// 1 wins.
	letGo, let := make(chan struct{}), make(chan struct{})
	first, ok := e.race(s.ctx, s, []int{0, 1}, nil, nil, func(ctx context.Context, i int) (*chain.Chain, error) {
		if i == 0 {
			<-ctx.Done()
			close(letGo)
			<-let
			return nil, ctx.Err()
		}
		return stand(), nil
	})
	if !ok || first.Index != 1 {
		t.Fatalf("the first race came to %d", first.Index)
	}
	defer first.Chain.Close()
	<-letGo

	// The second waits for 0 to end.
	began := make(chan struct{})
	second := make(chan chain.Result, 1)
	go func() {
		r, _ := e.race(s.ctx, s, []int{0}, nil, nil, func(ctx context.Context, i int) (*chain.Chain, error) {
			close(began)
			return stand(), nil
		})
		second <- r
	}()
	select {
	case <-began:
		t.Fatal("a race began while an attempt of the one before was still going")
	case <-time.After(100 * time.Millisecond):
	}
	close(let)
	select {
	case r := <-second:
		if r.Index != 0 {
			t.Fatalf("the second race came to %d", r.Index)
		}
		r.Chain.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the second race did not begin when the one before was over")
	}

	// A race called off while it waits says so, and the one after it
	// still waits for all before.
	held := make(chan struct{})
	third, _ := e.race(s.ctx, s, []int{0, 1}, nil, nil, func(ctx context.Context, i int) (*chain.Chain, error) {
		if i == 0 {
			<-ctx.Done()
			<-held
			return nil, ctx.Err()
		}
		return stand(), nil
	})
	defer third.Chain.Close()
	ctx, cancel := context.WithCancel(s.ctx)
	cancel()
	if r, ok := e.race(ctx, s, []int{0}, nil, nil, func(context.Context, int) (*chain.Chain, error) {
		t.Error("a race that was called off began")
		return nil, errors.New("no")
	}); ok || r.Chain != nil {
		t.Errorf("a race called off came to %d", r.Index)
	}
	close(held)
	s.cancel()
	s.work.Wait()
}

func TestFailed(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	w.Break("a", true)
	w.Silence("b", true)
	settings := settingsFor()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings.SOCKS5.Listen = ln.Addr().String()
	ln.Close()

	// One round, and then the reasons: a chain that cannot be built, and
	// one that is up and carries nothing.
	if err := e.Connect(ctx, profileOf("a", "b"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateFailed)
	for _, want := range []string{"no chain could connect", "chain 0: ", "a is broken", "chain 1: fake-b > direct is up and carries nothing", "no stream to health.test:443"} {
		if !strings.Contains(s.Error, want) {
			t.Errorf("the reasons lack %q: %s", want, s.Error)
		}
	}
	if s.Profile != "test" || s.Chain != "" || s.SOCKS5 != "" || w.Builds() != "a b" {
		t.Errorf("failed: %+v", s)
	}
	// Nothing is left up: the proxy's address is free, the chains closed.
	if n := w.Open(); n != 0 {
		t.Errorf("%d stages are open", n)
	}
	held, err := net.Listen("tcp", settings.SOCKS5.Listen)
	if err != nil {
		t.Fatalf("the proxy's address is not free: %v", err)
	}

	// Connecting again from there is allowed. With the proxy's address
	// taken it fails at once, and says so to the caller too.
	err = e.Connect(ctx, profileOf("a", "b"), settings, ConnectOptions{})
	if err == nil || !strings.Contains(err.Error(), "the SOCKS5 proxy cannot listen") {
		t.Errorf("connecting with the proxy's address taken: %v", err)
	}
	if s := e.Status(); s.State != StateFailed || !strings.Contains(s.Error, "cannot listen") {
		t.Errorf("after that: %+v", s)
	}
	held.Close()

	// Disconnecting clears the failure.
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.State != StateIdle || s.Error != "" || s.Profile != "" {
		t.Errorf("after disconnecting a failure: %+v", s)
	}
	// And with the chains mended it connects.
	w.Silence("b", false)
	if err := e.Connect(ctx, profileOf("a", "b"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Chain != "fake-b > direct" || s.SOCKS5 != settings.SOCKS5.Listen {
		t.Errorf("connected: %+v", s)
	}
}

func TestKeepTrying(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	w.Break("a", true)
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	// Round after round, and the proxy is up meanwhile: what dials
	// through it is told there is no connection.
	deadline := time.Now().Add(5 * time.Second)
	for strings.Count(w.Builds(), "a") < 1 || e.Status().SOCKS5 == "" {
		if time.Now().After(deadline) {
			t.Fatal("no attempts")
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if rounds := strings.Count(w.Builds(), "a"); rounds < 2 {
		t.Errorf("%d more rounds in a tenth of a second", rounds)
	}
	s := e.Status()
	if s.State != StateConnecting {
		t.Fatalf("while trying: %+v", s)
	}
	if _, code := throughProxy(t, s.SOCKS5, "echo.test:80"); code != byte(transport.DialNetworkUnreachable) {
		t.Errorf("a dial with no connection came back as %d", code)
	}
	w.Break("a", false)
	await(t, e, StateConnected)

	// Disconnecting ends the trying, too.
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	w.Break("a", true)
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := e.Disconnect(ctx); err != nil || e.Status().State != StateIdle {
		t.Fatalf("disconnecting while trying: %v, %s", err, e.Status().State)
	}
	w.Builds()
	time.Sleep(100 * time.Millisecond)
	if got := w.Builds(); got != "" {
		t.Errorf("built %q after disconnecting", got)
	}
}

// A connection that stops carrying traffic is noticed, and made again.
func TestALostConnectionIsMadeAgain(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	sub := e.Subscribe()
	defer sub.Cancel()
	if err := e.Connect(ctx, profileOf("a", "b"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	proxy := s.SOCKS5
	w.Builds()

	// The tunnel goes quiet. Nothing dials, so it is the engine's own
	// check that finds out; a goes on failing and b takes over, with the
	// proxy where it was.
	w.Silence("a", true)
	deadline := time.Now().Add(10 * time.Second)
	for {
		if s = e.Status(); s.State == StateConnected && s.Chain == "fake-b > direct" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the tunnel went quiet: %+v", s)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if s.SOCKS5 != proxy {
		t.Errorf("the proxy moved from %s to %s", proxy, s.SOCKS5)
	}
	if conn, code := throughProxy(t, proxy, "echo.test:80"); conn == nil {
		t.Errorf("the proxy refused with %d", code)
	} else {
		conn.Close()
	}
	// a was lost soon after it connected, so b is tried first.
	if got := w.Builds(); got != "b" {
		t.Errorf("built %q", got)
	}
	if n := w.Open(); n != 1 { // b; a was closed when it was lost
		t.Errorf("%d stages are open", n)
	}

	// The states it went through, as a subscriber saw them, and why. A
	// status comes with each change of state, and again when the chains
	// being tried change.
	var states []string
	why := ""
	for len(states) < 4 {
		select {
		case u := <-sub.C:
			if u.Status != nil {
				if len(states) == 0 || states[len(states)-1] != u.Status.StateName {
					states = append(states, u.Status.StateName)
				}
				if u.Status.State == StateReconnecting {
					why = u.Status.Error
				}
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("saw only %v", states)
		}
	}
	if strings.Join(states, " ") != "connecting connected reconnecting connected" || !strings.Contains(why, "no stream to health.test:443") {
		t.Errorf("states %v, reconnecting because %q", states, why)
	}
}

// With only chains that stay down, a lost connection is tried again for as
// long as the settings say, and then the engine fails.
func TestALostConnectionIsGivenUp(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	settings := settingsFor()
	settings.Reconnect.GiveUpAfterS = 1
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Break("a", true)
	w.Silence("a", true)
	lost := time.Now()
	await(t, e, StateReconnecting)
	s := await(t, e, StateFailed)
	if took := time.Since(lost); took < time.Second || took > 5*time.Second {
		t.Errorf("gave up after %v", took)
	}
	if !strings.Contains(s.Error, "a is broken") || s.SOCKS5 != "" || w.Open() != 0 {
		t.Errorf("after giving up: %+v, %d stages open", s, w.Open())
	}
	if rounds := strings.Count(w.Builds(), "a"); rounds < 3 {
		t.Errorf("%d rounds in a second", rounds)
	}
}

// Dials that fail in the way a dead tunnel fails bring the check forward:
// the engine does not wait out its interval while applications get nothing.
func TestFailingDialsBringTheCheckForward(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	e.healthInterval = time.Hour
	if err := e.Connect(ctx, profileOf("a", "b"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Silence("a", true)
	for range suspicionThreshold {
		dctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
		if _, err := e.out.DialStream(dctx, mustAddress(t, "echo.test:80")); transport.CodeOf(err) != transport.DialTimeout {
			t.Fatalf("a dial into a dead tunnel: %v", err)
		}
		cancel()
	}
	deadline := time.Now().Add(5 * time.Second)
	for e.Status().Chain != "fake-b > direct" {
		if time.Now().After(deadline) {
			t.Fatalf("the dead tunnel was not noticed: %+v", e.Status())
		}
		time.Sleep(5 * time.Millisecond)
	}

	// A caller that goes away, or a destination that refuses, says
	// nothing against the tunnel.
	before := e.out.doubts.Load()
	gone, cancel := context.WithCancel(ctx)
	cancel()
	e.out.judge(gone, &transport.DialError{Code: transport.DialTimeout})
	if e.out.doubts.Load() != before {
		t.Error("a caller that went away counted against the tunnel")
	}
	e.out.judge(ctx, &transport.DialError{Code: transport.DialGeneralFailure})
	e.out.judge(ctx, &transport.DialError{Code: transport.DialConnectionRefused})
	if e.out.doubts.Load() != 0 {
		t.Error("a refusal from the far end did not clear the doubts")
	}
}

func mustAddress(t *testing.T, s string) transport.Address {
	t.Helper()
	a, err := transport.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Without targets nothing is checked: a chain that could be built counts
// as connected, and stays so.
func TestWithoutAHealthCheck(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	settings := settingsFor()
	settings.Health.Targets = nil
	w.Silence("a", true)
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	time.Sleep(300 * time.Millisecond)
	dials := w.Dials()
	if s := e.Status(); s.State != StateConnected || dials != 0 {
		t.Errorf("without a health check: %+v, %d dials", s, dials)
	}
	// No proxy either, when the settings say so.
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	settings.SOCKS5.Listen = config.SOCKS5Off
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.SOCKS5 != "" {
		t.Errorf("with the proxy off: %+v", s)
	}
}

// Subscribers get every change of state and the log, and a slow one holds
// nothing up. (A status also comes when the chains being tried change.)
func TestSubscribers(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	var logged lockedBuffer
	e := running(t, w, func(c *Config) {
		c.Logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug}))
	})
	sub, slow := e.Subscribe(), e.Subscribe()
	defer slow.Cancel() // never read

	w.Break("a", true)
	if err := e.Connect(ctx, profileOf("a", "b"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	var states, messages []string
	for len(states) < 4 {
		select {
		case u := <-sub.C:
			switch {
			case u.Status != nil:
				if len(states) == 0 || states[len(states)-1] != u.Status.StateName {
					states = append(states, u.Status.StateName)
				}
			case u.Log != nil:
				var record struct {
					Level, Msg string
					Chain      any
				}
				if err := json.Unmarshal(u.Log, &record); err != nil || record.Level == "" {
					t.Fatalf("a log record: %s, %v", u.Log, err)
				}
				messages = append(messages, record.Level+" "+record.Msg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("saw only %v", states)
		}
	}
	if got := strings.Join(states, " "); got != "connecting connected disconnecting idle" {
		t.Errorf("states %q", got)
	}
	if got := strings.Join(messages, "; "); got != "INFO the network the device is on; WARN chain failed; INFO connected" {
		t.Errorf("log %q", got)
	}
	// The same went to the engine's own logger.
	if text := logged.String(); !strings.Contains(text, "chain failed") || !strings.Contains(text, `msg=connected profile=Test chain="fake-b > direct"`) {
		t.Errorf("the engine's log:\n%s", text)
	}
	// A subscription that was cancelled is closed, and gets no more.
	sub.Cancel()
	sub.Cancel()
	select {
	case _, open := <-sub.C:
		if open {
			// One update may have been on its way.
			if _, open := <-sub.C; open {
				t.Error("a cancelled subscription still delivers")
			}
		}
	case <-time.After(5 * time.Second):
		t.Error("a cancelled subscription was not closed")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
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

// An engine that is stopped takes everything down, and says so to whoever
// asks afterwards.
func TestStopping(t *testing.T) {
	w := testpeer.NewExits()
	e := New(Config{Registry: registryOf(t, w)})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		e.Run(ctx)
		close(done)
	}()
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not stop")
	}
	if n := w.Open(); n != 0 {
		t.Errorf("%d stages are open", n)
	}
	if conn, err := net.DialTimeout("tcp", s.SOCKS5, time.Second); err == nil {
		conn.Close()
		t.Error("the proxy still listens")
	}
	if s := e.Status(); s.State != StateIdle || s.Chain != "" {
		t.Errorf("a stopped engine: %+v", s)
	}
	background := context.Background()
	if err := e.Connect(background, profileOf("a"), settingsFor(), ConnectOptions{}); !errors.Is(err, ErrStopped) {
		t.Errorf("connecting a stopped engine: %v", err)
	}
	if err := e.Disconnect(background); !errors.Is(err, ErrStopped) {
		t.Errorf("disconnecting a stopped engine: %v", err)
	}
	// One that never ran gives way to the caller's patience.
	never := New(Config{Registry: registryOf(t, w)})
	short, stop := context.WithTimeout(background, 50*time.Millisecond)
	defer stop()
	if err := never.Disconnect(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("an engine that does not run: %v", err)
	}
}

// Disconnects that come together are all answered when it is done.
func TestDisconnectingTwice(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	errs := make(chan error, 4)
	for range 4 {
		go func() { errs <- e.Disconnect(ctx) }()
	}
	for range 4 {
		select {
		case err := <-errs:
			// One takes it down; another may come when it is down.
			if err != nil && !errors.Is(err, ErrInvalidTransition) {
				t.Errorf("a disconnect among several: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a disconnect was not answered")
		}
	}
	if s := e.Status(); s.State != StateIdle {
		t.Errorf("after them: %+v", s)
	}
}

// toAddress is throughProxy for a destination that is an IPv4 address.
func toAddress(t *testing.T, proxy string, dst *net.TCPAddr) (net.Conn, byte) {
	t.Helper()
	conn, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	request := append([]byte{5, 1, 0, 5, 1, 0, 1}, dst.IP.To4()...)
	request = append(request, byte(dst.Port>>8), byte(dst.Port))
	conn.Write(request)
	reply := make([]byte, 2+10)
	if _, err := io.ReadFull(conn, reply); err != nil {
		conn.Close()
		t.Fatalf("the proxy's answer: %v", err)
	}
	if reply[3] != 0 {
		conn.Close()
		return nil, reply[3]
	}
	return conn, 0
}

// The routing rules decide what goes through the tunnel: what they send
// directly is reached from this device, also while there is no tunnel, and
// what they refuse is refused.
func TestRouting(t *testing.T) {
	ctx := context.Background()
	// A server on this device that says who it is: what reaches it did
	// not go through the exits, which echo.
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	go func() {
		for {
			conn, err := local.Accept()
			if err != nil {
				return
			}
			conn.Write([]byte("local"))
			conn.Close()
		}
	}()
	localAddr := local.Addr().(*net.TCPAddr)
	saysLocal := func(conn net.Conn) bool {
		defer conn.Close()
		got, _ := io.ReadAll(conn)
		return string(got) == "local"
	}

	w := testpeer.NewExits()
	e := running(t, w, nil)
	settings := settingsFor()
	if err := json.Unmarshal([]byte(`{
		"rules": [
			{"domain_suffix": ["blocked.test"], "action": "block"},
			{"domain": ["localhost"], "action": "direct"},
			{"ip": ["127.0.0.0/8"], "port": ["`+fmt.Sprint(localAddr.Port)+`"], "action": "direct"},
			{"ip": ["127.0.0.0/8"], "action": "block"}
		]
	}`), &settings.Routing); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	w.Reached()

	// Through the tunnel, as without rules.
	conn, code := throughProxy(t, s.SOCKS5, "echo.test:80")
	if conn == nil {
		t.Fatalf("the proxy refused with %d", code)
	}
	conn.Write([]byte("ping"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("the echo: %q, %v", got, err)
	}
	conn.Close()
	// Directly: by address and by name.
	if conn, code = toAddress(t, s.SOCKS5, localAddr); conn == nil || !saysLocal(conn) {
		t.Fatalf("an address the rules send directly: code %d", code)
	}
	if conn, code = throughProxy(t, s.SOCKS5, fmt.Sprintf("localhost:%d", localAddr.Port)); conn == nil || !saysLocal(conn) {
		t.Fatalf("a name the rules send directly: code %d", code)
	}
	// Refused: by name and by address.
	if conn, code = throughProxy(t, s.SOCKS5, "www.blocked.test:443"); conn != nil || code != byte(transport.DialNotAllowed) {
		t.Errorf("a name the rules refuse: code %d", code)
	}
	if conn, code = toAddress(t, s.SOCKS5, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}); conn != nil || code != byte(transport.DialNotAllowed) {
		t.Errorf("an address the rules refuse: code %d", code)
	}
	// Only what went through the tunnel was asked of the exit.
	if reached := w.Reached(); len(reached) != 1 || reached[0] != "echo.test:80" {
		t.Errorf("asked of the exit: %v", reached)
	}
	if s = e.Status(); s.StreamsOpened != 1 || s.StreamsFailed != 0 || s.Direct != 2 || s.Blocked != 2 {
		t.Errorf("counted: %+v", s)
	}

	// Without a tunnel, what is reached directly still is; the rest has
	// nowhere to go.
	w.Break("a", true)
	w.Silence("a", true)
	await(t, e, StateReconnecting)
	if conn, code = toAddress(t, s.SOCKS5, localAddr); conn == nil || !saysLocal(conn) {
		t.Fatalf("directly while there is no tunnel: code %d", code)
	}
	if conn, code = throughProxy(t, s.SOCKS5, "echo.test:80"); conn != nil || code != byte(transport.DialNetworkUnreachable) {
		t.Errorf("through the tunnel while there is none: code %d", code)
	}
	if conn, code = throughProxy(t, s.SOCKS5, "www.blocked.test:443"); conn != nil || code != byte(transport.DialNotAllowed) {
		t.Errorf("refused while there is no tunnel: code %d", code)
	}
	w.Break("a", false)
	w.Silence("a", false)
	await(t, e, StateConnected)
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// A new connection counts from zero, and without rules everything
	// goes through the tunnel again: the exit is asked for this device.
	if err := e.Connect(ctx, profileOf("a"), settingsFor(), ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s = await(t, e, StateConnected)
	if s.Direct != 0 || s.Blocked != 0 {
		t.Errorf("counters of a new connection: %+v", s)
	}
	w.Reached()
	if conn, _ = toAddress(t, s.SOCKS5, localAddr); conn != nil {
		conn.Close()
	}
	if reached := w.Reached(); len(reached) != 1 || reached[0] != localAddr.String() {
		t.Errorf("without rules, asked of the exit: %v", reached)
	}
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// Rules that name a list that cannot be read are not taken, and
	// nothing is taken up for them.
	settings = settingsFor()
	settings.Routing.Direct = []string{"work"}
	settings.Routing.Lists = map[string]string{"work": t.TempDir() + "/missing.txt"}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); !errors.Is(err, config.ErrInvalid) || !strings.Contains(err.Error(), `routing.list "work"`) {
		t.Errorf("a list that cannot be read: %v", err)
	}
	if s := e.Status(); s.State != StateIdle {
		t.Errorf("after rules that were not taken: %+v", s)
	}
}

// Datagrams are routed like streams.
func TestRoutingDatagrams(t *testing.T) {
	ctx := context.Background()
	local, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := local.ReadFrom(buf)
			if err != nil {
				return
			}
			local.WriteTo(append([]byte("local:"), buf[:n]...), from)
		}
	}()
	rules, err := router.New(router.Config{Rules: []router.Rule{
		{IP: []string{"127.0.0.1"}, Network: "udp", Action: router.Direct},
		{Port: []string{"443"}, Network: "udp", Action: router.Block},
	}})
	if err != nil {
		t.Fatal(err)
	}
	var counted routeCounters
	dial := &routed{router: rules, tunnel: newOutbound(), log: slog.New(slog.DiscardHandler), c: &counted}

	dst, _ := transport.ParseAddress(local.LocalAddr().String())
	conn, err := dial.DialPacket(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.WriteTo([]byte("ping"), nil); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	n, _, err := conn.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "local:ping" {
		t.Fatalf("a datagram sent directly: %q, %v", buf[:n], err)
	}

	quic, _ := transport.ParseAddress("example.com:443")
	if _, err := dial.DialPacket(ctx, quic); transport.CodeOf(err) != transport.DialNotAllowed {
		t.Errorf("a datagram the rules refuse: %v", err)
	}
	// A stream to the same destination is another matter.
	if _, err := dial.DialStream(ctx, quic); transport.CodeOf(err) != transport.DialNetworkUnreachable {
		t.Errorf("a stream the rules leave to the tunnel, without one: %v", err)
	}
	dns, _ := transport.ParseAddress("example.com:53")
	if _, err := dial.DialPacket(ctx, dns); transport.CodeOf(err) != transport.DialNetworkUnreachable {
		t.Errorf("a datagram the rules leave to the tunnel, without one: %v", err)
	}
	if counted.direct.Load() != 1 || counted.blocked.Load() != 1 {
		t.Errorf("counted: %d direct, %d blocked", counted.direct.Load(), counted.blocked.Load())
	}
}

// named gives the stand-in device a name.
type named struct {
	*testpeer.AppsDevice
	name string
}

func (n named) Name() string { return n.name }

// With a tunnel device, what applications send as IP packets is carried
// like what they ask of the proxy: names are looked up through the tunnel,
// and the routing rules decide, by address and by the name an application
// says it wants.
func TestTunnelDevice(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	// A server on an address of this machine's that is not loopback:
	// applications do not send what is for themselves into a device.
	own := ""
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil && !ipnet.IP.IsLoopback() {
				own = ipnet.IP.String()
				break
			}
		}
	}
	var local net.Listener
	if own != "" {
		var err error
		if local, err = net.Listen("tcp", net.JoinHostPort(own, "0")); err != nil {
			t.Fatal(err)
		}
		defer local.Close()
		go func() {
			for {
				conn, err := local.Accept()
				if err != nil {
					return
				}
				conn.Write([]byte("local"))
				conn.Close()
			}
		}()
	} else {
		own = "192.0.2.200" // nothing is there; the rule is still a rule
	}

	// The applications ask a resolver of their network's; which one
	// does not matter, the device answers for it.
	apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer apps.Close()
	var opened []TUNOptions
	w := testpeer.NewExits()
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(o TUNOptions) (TUNDevice, error) {
			opened = append(opened, o)
			return named{apps.Device(), "test0"}, nil
		}
	})
	e.healthInterval = time.Hour // the test is not about losing the tunnel

	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, Name: "wanted0", MTU: 1400, DNS: []string{"tcp://198.51.100.99"}}
	if err := json.Unmarshal([]byte(`{"rules": [
		{"domain_suffix": ["blocked.test"], "action": "block"},
		{"ip": ["`+own+`"], "action": "direct"}
	]}`), &settings.Routing); err != nil {
		t.Fatal(err)
	}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	if s.TUN != "test0" || s.SOCKS5 != "" {
		t.Errorf("the status: %+v", s)
	}
	if len(opened) != 1 || opened[0].Name != "wanted0" || opened[0].MTU != 1400 {
		t.Errorf("the device was asked for as %+v", opened)
	}
	w.Reached()

	// By name: looked up through the tunnel, then carried through it.
	conn, err := apps.DialContext(ctx, "tcp", "echo.test:80")
	if err != nil {
		t.Fatalf("a destination by name: %v", err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n"))
	got := make([]byte, 14)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "GET / HTTP/1.1" {
		t.Fatalf("the echo through the device: %q, %v", got, err)
	}
	conn.Close()
	reached := strings.Join(w.Reached(), " ")
	if !strings.Contains(reached, "198.51.100.99:53") || !strings.Contains(reached, testpeer.ExitsAddress.String()+":80") {
		t.Errorf("asked of the exit: %s", reached)
	}

	// A name the rules refuse does not exist.
	if conn, err := apps.DialContext(ctx, "tcp", "www.blocked.test:80"); err == nil {
		conn.Close()
		t.Error("a name the rules refuse was reached")
	}
	// And an application that knows the address already is refused by
	// the name it says it wants.
	conn, err = apps.DialContext(ctx, "tcp", "203.0.113.5:80")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("GET / HTTP/1.1\r\nHost: www.blocked.test\r\n\r\n"))
	if n, err := conn.Read(make([]byte, 10)); err == nil {
		t.Errorf("a refused name got %d bytes back", n)
	}
	conn.Close()
	if reached := strings.Join(w.Reached(), " "); strings.Contains(reached, "203.0.113.5") {
		t.Errorf("the exit was asked for a destination the rules refuse: %s", reached)
	}

	// An address the rules send directly is reached from this device.
	direct := uint64(0)
	if local != nil {
		conn, err = apps.DialContext(ctx, "tcp", local.Addr().String())
		if err != nil {
			t.Fatalf("an address the rules send directly: %v", err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if got, _ := io.ReadAll(conn); string(got) != "local" {
			t.Errorf("an address the rules send directly answered %q", got)
		}
		conn.Close()
		direct = 1
	}
	if s := e.Status(); s.Direct != direct || s.Blocked != 1 || s.StreamsOpened < 2 {
		t.Errorf("counted: %+v", s)
	}

	// The device goes with the connection.
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := apps.ReadPacket(make([]byte, 1500)); err == nil {
		t.Error("the device outlived the connection")
	}
	if s := e.Status(); s.TUN != "" {
		t.Errorf("the status after disconnecting: %+v", s)
	}
}

// A device that cannot be opened is said when connecting, and nothing is
// left behind: the proxy's address is free again.
func TestTunnelDeviceThatCannotBeOpened(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	settings := settingsFor()
	settings.TUN.Enabled = true
	settings.TUN.DNS = []string{"tcp://198.51.100.99"}

	e := running(t, w, nil)
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); !errors.Is(err, ErrNoTUN) {
		t.Errorf("without a way to open one: %v", err)
	}
	if s := e.Status(); s.State != StateFailed || s.SOCKS5 != "" || s.TUN != "" {
		t.Errorf("the status: %+v", s)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	settings.SOCKS5.Listen = ln.Addr().String()
	ln.Close()
	refused := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(TUNOptions) (TUNDevice, error) { return nil, errors.New("needs root") }
	})
	if err := refused.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err == nil || !strings.Contains(err.Error(), "needs root") {
		t.Errorf("a device that cannot be opened: %v", err)
	}
	if ln, err = net.Listen("tcp", settings.SOCKS5.Listen); err != nil {
		t.Errorf("the proxy's address after a failed connect: %v", err)
	} else {
		ln.Close()
	}
	// Without the device the same settings connect.
	settings.TUN.Enabled = false
	if err := refused.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, refused, StateConnected)
	refused.Disconnect(ctx)
}

// The HTTP proxy, asked for, carries a CONNECT through the tunnel beside
// SOCKS5, asks for its credentials, and goes with the session.
func TestHTTPProxy(t *testing.T) {
	ctx := context.Background()
	w := testpeer.NewExits()
	e := running(t, w, nil)
	settings := settingsFor()
	settings.HTTP = config.HTTPSettings{Listen: "127.0.0.1:0", Username: "u", Password: "p"}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	s := await(t, e, StateConnected)
	if s.HTTP == "" || s.SOCKS5 == "" {
		t.Fatalf("connected: %+v", s)
	}
	ask := func(auth string) (net.Conn, *bufio.Reader, string) {
		t.Helper()
		conn, err := net.Dial("tcp", s.HTTP)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "CONNECT echo.test:80 HTTP/1.1\r\nHost: echo.test:80\r\n%s\r\n", auth)
		r := bufio.NewReader(conn)
		line, err := r.ReadString('\n')
		if err != nil {
			conn.Close()
			t.Fatal(err)
		}
		return conn, r, line
	}
	if conn, _, line := ask(""); !strings.Contains(line, " 407 ") {
		t.Errorf("without credentials: %q", line)
	} else {
		conn.Close()
	}
	conn, r, line := ask("Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("u:p")) + "\r\n")
	if !strings.Contains(line, " 200 ") {
		t.Fatalf("with them: %q", line)
	}
	// The answer's empty line, then the echo.
	r.ReadString('\n')
	conn.Write([]byte("novra"))
	got := make([]byte, 5)
	if _, err := io.ReadFull(r, got); err != nil || string(got) != "novra" {
		t.Errorf("the echo: %q, %v", got, err)
	}
	conn.Close()

	proxy := s.HTTP
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if s := e.Status(); s.HTTP != "" {
		t.Errorf("after disconnecting: %+v", s)
	}
	if conn, err := net.DialTimeout("tcp", proxy, time.Second); err == nil {
		conn.Close()
		t.Errorf("the HTTP proxy still listens")
	}
}

// Another profile connected while one is: the device stays, and carries
// through the new one once it is up; asked to close on a switch, it is
// opened again. The old session's proxy is gone either way.
func TestSwitchKeepsTheDevice(t *testing.T) {
	ctx := context.Background()
	var devices []*testpeer.Apps
	for range 2 {
		apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
		if err != nil {
			t.Fatal(err)
		}
		defer apps.Close()
		devices = append(devices, apps)
	}
	var mu sync.Mutex
	opened := 0
	w := testpeer.NewExits()
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(o TUNOptions) (TUNDevice, error) {
			mu.Lock()
			defer mu.Unlock()
			d := devices[opened]
			opened++
			return named{d.Device(), fmt.Sprintf("test%d", opened-1)}, nil
		}
	})
	e.healthInterval = time.Hour
	opens := func() int {
		mu.Lock()
		defer mu.Unlock()
		return opened
	}
	echo := func(apps *testpeer.Apps) {
		t.Helper()
		conn, err := apps.DialContext(ctx, "tcp", "echo.test:80")
		if err != nil {
			t.Fatalf("through the device: %v", err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		conn.Write([]byte("GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n"))
		got := make([]byte, 14)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "GET / HTTP/1.1" {
			t.Fatalf("the echo through the device: %q, %v", got, err)
		}
	}

	settings := settingsFor()
	settings.TUN = config.TUNSettings{Enabled: true, DNS: []string{"tcp://198.51.100.99"}}
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	first := await(t, e, StateConnected)
	echo(devices[0])

	other := testpeer.ExitsProfile("other", "b")
	other.Name = "Other"
	if err := e.Connect(ctx, other, settings, ConnectOptions{}); err != nil {
		t.Fatalf("switching: %v", err)
	}
	s := await(t, e, StateConnected)
	if s.Profile != "other" || s.Chain != "fake-b > direct" || s.TUN != "test0" || s.SOCKS5 == "" {
		t.Errorf("after switching: %+v", s)
	}
	if n := opens(); n != 1 {
		t.Errorf("the device was opened %d times", n)
	}
	echo(devices[0])
	if conn, err := net.DialTimeout("tcp", first.SOCKS5, time.Second); err == nil && first.SOCKS5 != s.SOCKS5 {
		conn.Close()
		t.Errorf("the old proxy still listens")
	}

	// Closed on a switch, as asked: a device of its own, the old one
	// gone.
	settings.TUN.CloseOnSwitch = true
	if err := e.Connect(ctx, profileOf("a"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	if s := await(t, e, StateConnected); s.Profile != "test" || s.TUN != "test1" {
		t.Errorf("after switching again: %+v", s)
	}
	if _, err := devices[0].ReadPacket(make([]byte, 1500)); err == nil {
		t.Error("the device closed on the switch outlived it")
	}
	echo(devices[1])

	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := devices[1].ReadPacket(make([]byte, 1500)); err == nil {
		t.Error("the device outlived the connection")
	}
}

// TestTunnelResolverOverDatagrams asks the names of the device's
// applications of a resolver over UDP: over the way's datagrams where it
// carries them, over TCP where it does not.
func TestTunnelResolverOverDatagrams(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var devices []*testpeer.Apps
	for range 2 {
		apps, err := testpeer.NewApps(netip.MustParseAddr("192.168.1.1"))
		if err != nil {
			t.Fatal(err)
		}
		defer apps.Close()
		devices = append(devices, apps)
	}
	opened := 0
	w := testpeer.NewExits()
	e := running(t, w, func(cfg *Config) {
		cfg.OpenTUN = func(o TUNOptions) (TUNDevice, error) {
			d := devices[opened]
			opened++
			return named{d.Device(), fmt.Sprintf("test%d", opened-1)}, nil
		}
	})
	e.healthInterval = time.Hour
	echo := func(apps *testpeer.Apps) {
		t.Helper()
		conn, err := apps.DialContext(ctx, "tcp", "echo.test:80")
		if err != nil {
			t.Fatalf("a destination by name: %v", err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		conn.Write([]byte("GET / HTTP/1.1\r\nHost: echo.test\r\n\r\n"))
		got := make([]byte, 14)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "GET / HTTP/1.1" {
			t.Fatalf("the echo through the device: %q, %v", got, err)
		}
	}

	settings := settingsFor()
	settings.SOCKS5.Listen = config.SOCKS5Off
	settings.TUN = config.TUNSettings{Enabled: true, DNS: []string{"udp://198.51.100.99"}, CloseOnSwitch: true}

	// A way that carries datagrams: the resolver is asked over them.
	options, _ := json.Marshal(map[string]any{"type": "fake", "name": "a", "packets": true})
	packets := config.Profile{Schema: config.SchemaVersion, ID: "packets", Name: "Packets", Chains: []config.Chain{{
		Exit: config.Stage{Type: "fake", Options: options}, Carrier: config.Stage{Type: "direct"},
	}}}
	if err := e.Connect(ctx, packets, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Reached()
	w.Datagrams()
	echo(devices[0])
	if got := strings.Join(w.Datagrams(), " "); !strings.Contains(got, "198.51.100.99:53") {
		t.Errorf("datagrams went to %v", got)
	}
	if reached := strings.Join(w.Reached(), " "); strings.Contains(reached, "198.51.100.99") {
		t.Errorf("the resolver was asked over a stream: %s", reached)
	}

	// A way that carries none: over TCP, through it.
	if err := e.Connect(ctx, profileOf("b"), settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	await(t, e, StateConnected)
	w.Reached()
	echo(devices[1])
	if reached := strings.Join(w.Reached(), " "); !strings.Contains(reached, "198.51.100.99:53") {
		t.Errorf("asked of the exit: %s", reached)
	}
	if got := w.Datagrams(); len(got) != 0 {
		t.Errorf("datagrams went to %v through a way that carries none", got)
	}
	if err := e.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestLogLevel keeps the log at the level the settings ask: debug lines
// reach the app when asked for, lighter lines stop at a heavier level, and
// none stops everything.
func TestLogLevel(t *testing.T) {
	e := running(t, testpeer.NewExits(), nil)
	sub := e.Subscribe()
	defer sub.Cancel()
	said := func(want string, within time.Duration) bool {
		t.Helper()
		deadline := time.After(within)
		for {
			select {
			case u := <-sub.C:
				if u.Log != nil && strings.Contains(string(u.Log), want) {
					return true
				}
			case <-deadline:
				return false
			}
		}
	}
	e.log.Debug("debug one")
	if said("debug one", 200*time.Millisecond) {
		t.Error("a debug line at the info level")
	}
	e.SetLogLevel("debug")
	if !said("the log is kept at a new level", time.Second) {
		t.Error("the new level was not said")
	}
	e.log.Debug("debug two")
	if !said("debug two", time.Second) {
		t.Error("a debug line at the debug level")
	}
	e.SetLogLevel("warn")
	e.log.Info("info three")
	e.log.Warn("warn three")
	if !said("warn three", time.Second) {
		t.Error("a warning at the warn level")
	}
	e.log.Info("info four")
	if said("info four", 200*time.Millisecond) {
		t.Error("an info line at the warn level")
	}
	e.SetLogLevel("none")
	e.log.Error("error five")
	if said("error five", 200*time.Millisecond) {
		t.Error("an error at none")
	}
	e.SetLogLevel("")
	e.log.Info("info six")
	if !said("info six", time.Second) {
		t.Error("an info line at the default level")
	}
}

// TestLogDurations writes a duration in the log the app shows as people
// read it.
func TestLogDurations(t *testing.T) {
	e := running(t, testpeer.NewExits(), nil)
	sub := e.Subscribe()
	defer sub.Cancel()
	e.log.Info("a way lived", "lived", 8800*time.Millisecond)
	deadline := time.After(time.Second)
	for {
		select {
		case u := <-sub.C:
			if u.Log != nil && strings.Contains(string(u.Log), "a way lived") {
				if !strings.Contains(string(u.Log), `"lived":"8.8s"`) {
					t.Errorf("the duration: %s", u.Log)
				}
				return
			}
		case <-deadline:
			t.Fatal("not logged")
		}
	}
}
