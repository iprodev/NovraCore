// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// silentAt is an address that takes queries over UDP, and connections over TCP, and answers
// none; asked counts the queries.
func silentAt(t *testing.T) (addr string, asked *atomic.Int64) {
	t.Helper()
	port := freePort(t)
	addr = fmt.Sprintf("127.0.0.1:%d", port)
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); ln.Close() })
	asked = new(atomic.Int64)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			asked.Add(1)
		}
	}()
	return addr, asked
}

// itsBench is a server with one way in, over DNS, that is asked itself, and an engine.
type itsBench struct {
	t       *testing.T
	ctx     context.Context
	srv     *server.Server
	at      string // of the server's DNS way
	profile config.Profile
	mem     *store.Store
	e       *Engine
	log     *lockedLog
	echo    string
	set     config.Settings
}

func newItsBench(t *testing.T) *itsBench {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &itsBench{t: t, ctx: ctx, at: fmt.Sprintf("127.0.0.1:%d", freePort(t)), log: &lockedLog{}}
	hemn, _ := server.NewUser("hemn")
	direct := true
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundDNS, Listen: b.at, Zone: "t.novra.test", Direct: &direct}},
		Users:    []server.User{hemn},
		State:    "state.json",
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	var err error
	if b.srv, err = server.Open(path, nil); err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- b.srv.Run(sctx) }()
	t.Cleanup(func() { stop(); <-done })
	time.Sleep(100 * time.Millisecond)
	link, err := b.srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	if b.profile, err = config.DecodeLink(link); err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	b.echo = echo.Addr().String()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	if b.mem, err = store.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	b.set = config.DefaultSettings()
	b.set.SOCKS5.Listen = "127.0.0.1:0"
	b.set.Health.Targets = []string{b.echo}
	b.set.Discovery.Enabled, b.set.Discovery.Lists = true, []string{"system"}
	b.e = New(Config{
		Registry: builtin.Registry(), Memory: b.mem, Network: func() string { return "wifi:home" }, Resolvers: func() []string { return nil },
		Logger: slog.New(slog.NewTextHandler(b.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { b.e.Run(ectx); close(stopped) }()
	t.Cleanup(func() { stopEngine(); <-stopped })
	return b
}

// with is the profile with the way's resolvers given, and its server asked itself at at.
func (b *itsBench) with(at string, resolvers ...string) config.Profile {
	b.t.Helper()
	c, err := discover.WithResolvers(b.profile.Chains[0], resolvers)
	if err == nil {
		c, err = discover.WithRecordHints(c, map[string]string{carrier.ItselfKey(netip.MustParseAddrPort(at), nil): "txt"})
	}
	if err != nil {
		b.t.Fatal(err)
	}
	p := b.profile
	p.Chains = []config.Chain{c}
	return p
}

// connect connects with p and says how long that took.
func (b *itsBench) connect(p config.Profile) time.Duration {
	b.t.Helper()
	start := time.Now()
	if err := b.e.Connect(b.ctx, p, b.set, ConnectOptions{}); err != nil {
		b.t.Fatal(err)
	}
	for st := b.e.Status(); st.State != StateConnected; st = b.e.Status() {
		if st.State == StateFailed || b.ctx.Err() != nil {
			b.t.Fatalf("the engine is %s: %s\n%s", st.StateName, st.Error, b.log)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return time.Since(start)
}

func (b *itsBench) echoes() {
	b.t.Helper()
	conn, err := net.Dial("tcp", b.e.Status().SOCKS5)
	if err != nil {
		b.t.Fatal(err)
	}
	defer conn.Close()
	if err := socksConnect(conn, b.echo); err != nil {
		b.t.Fatal(err)
	}
	if err := echoOnce(conn, "over the server itself"); err != nil {
		b.t.Fatal(err)
	}
}

func (b *itsBench) note(p config.Profile) itselfNote {
	return b.e.recallItself(p.ID, "wifi:home", p.Chains[0].Digest())
}

// told waits for what the server is told of being asked itself.
func (b *itsBench) told() (ok, failed int, why string) {
	b.t.Helper()
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		ok, failed = 0, 0
		for _, r := range b.srv.Reports(0, time.Time{}) {
			for _, try := range r.Tries {
				if try.Way != "dns" || try.Form != config.FormDirect {
					continue
				}
				if try.Port != 53 {
					b.t.Errorf("told of port %d", try.Port)
				}
				if try.OK {
					ok++
				} else {
					failed++
					why = try.Why
				}
			}
		}
		if ok+failed > 0 {
			return ok, failed, why
		}
	}
	b.t.Fatalf("the server was told nothing of being asked itself\n%s", b.log)
	return 0, 0, ""
}

// Where no resolver answers, the server itself does, soon, and no other is searched for; it
// is remembered, shown, and the server told of it.
func TestTheServerItselfWhereNoResolverAnswers(t *testing.T) {
	b := newItsBench(t)
	dead, _ := silentAt(t)
	p := b.with(b.at, dead)
	if took := b.connect(p); took > 3*time.Second {
		t.Errorf("connected after %v", took)
	}
	b.echoes()
	if n := b.note(p); n.over != "udp" {
		t.Errorf("remembered: %+v", n)
	}
	rs := b.e.Resolvers()
	if len(rs) != 2 || !rs[0].Itself || !rs[0].Alive || rs[0].Over != "udp" || rs[0].Address != "" || rs[0].Share < 0.5 || rs[1].Itself {
		t.Errorf("shown: %+v", rs)
	}
	if ok, failed, _ := b.told(); ok != 1 || failed != 0 {
		t.Errorf("told %d times that it answers, %d that it does not", ok, failed)
	}
	logged := b.log.String()
	if strings.Contains(logged, "looking for others") {
		t.Errorf("others were searched for:\n%s", logged)
	}
	if strings.Contains(logged, b.at) {
		t.Error("the log says where the server is")
	}
}

// Where it does not answer and a resolver does, all goes as without it; and it is not asked
// again with the next connection.
func TestTheServerItselfWhereItIsClosed(t *testing.T) {
	was := tellEvery
	setKnobs(func() { tellEvery = 100 * time.Millisecond })
	t.Cleanup(func() { setKnobs(func() { tellEvery = was }) })
	b := newItsBench(t)
	closed, asked := silentAt(t)
	p := b.with(closed, relayResolver(t, b.at))
	if took := b.connect(p); took > 2*time.Second {
		t.Errorf("connected after %v", took)
	}
	b.echoes()
	for end := time.Now().Add(8 * time.Second); b.note(p).fails == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not remembered\n%s", b.log)
		}
	}
	if n := b.note(p); n.fails != 1 || n.over != "" || time.Until(n.until()) < 25*time.Minute {
		t.Errorf("remembered: %+v", n)
	}
	if ok, failed, why := b.told(); ok != 0 || failed != 1 || why != "timeout" {
		t.Errorf("told %d times that it answers, %d that it does not (%s)", ok, failed, why)
	}
	if err := b.e.Disconnect(b.ctx); err != nil {
		t.Fatal(err)
	}
	before := asked.Load()
	b.connect(p)
	b.echoes()
	time.Sleep(time.Second)
	if n := asked.Load() - before; n != 0 {
		t.Errorf("asked %d times more", n)
	}
	if rs := b.e.Resolvers(); len(rs) != 1 || rs[0].Itself {
		t.Errorf("shown: %+v", rs)
	}
}

// Where it did not answer lately, but nothing else reaches the server now, it is asked all
// the same, and carries.
func TestTheServerItselfWhereNothingElseIsLeft(t *testing.T) {
	b := newItsBench(t)
	dead, _ := silentAt(t)
	p := b.with(b.at, dead)
	n := itselfNote{fails: 2, at: time.Now().Add(-time.Minute)}
	if err := b.mem.RememberFound(p.ID, "wifi:home", itselfKey+p.Chains[0].Digest(), []string{n.String()}); err != nil {
		t.Fatal(err)
	}
	if took := b.connect(p); took > 6*time.Second {
		t.Errorf("connected after %v", took)
	}
	b.echoes()
	if n := b.note(p); n.over != "udp" {
		t.Errorf("remembered: %+v", n)
	}
}

// What is remembered, as it is written, and until when the server is left alone.
func TestItselfNote(t *testing.T) {
	at := time.Unix(1_766_700_000, 0)
	for _, c := range []struct {
		n     itselfNote
		s     string
		until time.Duration
	}{
		{itselfNote{over: "udp", at: at}, "udp@1766700000", 0},
		{itselfNote{over: "tcp", at: at}, "tcp@1766700000", 0},
		{itselfNote{fails: 1, at: at}, "1@1766700000", 30 * time.Minute},
		{itselfNote{fails: 2, at: at}, "2@1766700000", 2 * time.Hour},
		{itselfNote{fails: 9, at: at}, "9@1766700000", 12 * time.Hour},
	} {
		if got := c.n.String(); got != c.s {
			t.Errorf("%+v is written %q", c.n, got)
		}
		got, ok := parseItselfNote(c.s)
		if !ok || got != c.n {
			t.Errorf("%q is %+v, %v", c.s, got, ok)
		}
		if until := got.until(); c.until == 0 != until.IsZero() || c.until > 0 && until != at.Add(c.until) {
			t.Errorf("%q: until %v", c.s, until)
		}
	}
	for _, bad := range []string{"", "udp", "udp@x", "0@1", "-1@1", "x@1"} {
		if n, ok := parseItselfNote(bad); ok {
			t.Errorf("%q is taken: %+v", bad, n)
		}
	}
}

// Where the server is asked itself is taken out of a link's way, whose identity it is no part
// of; the record types of the way's own resolvers stay.
func TestTheServerItselfInAChain(t *testing.T) {
	b := func(records string) config.Chain {
		var p config.Profile
		err := json.Unmarshal([]byte(`{"schema":1,"id":"p","name":"p","chains":[{"exit":{"type":"relay"},"session":{"type":"noise-kcp","server_key":"`+strings.Repeat("ab", 32)+`"},"wire":{"type":"dns","zone":"t.example.test"},"carrier":{"type":"dns","resolvers":["8.8.8.8:53","1.1.1.1:53"]`+records+`}}]}`), &p)
		if err != nil {
			t.Fatal(err)
		}
		return p.Chains[0]
	}
	plain := b("")
	for _, c := range []struct {
		records string
		addr    string
		names   []string
		left    string
	}{
		{"", "", nil, ""},
		{`,"records":{"203.0.113.5":"txt"}`, "203.0.113.5:53", hellos.DNSNames(), ""},
		{`,"records":{"https://203.0.113.5/a.example,b.example":"txt"}`, "203.0.113.5:53", []string{"a.example", "b.example"}, ""},
		{`,"records":{"203.0.113.5":"txt","8.8.8.8":"a"}`, "203.0.113.5:53", hellos.DNSNames(), `"records":{"8.8.8.8":"a"}`},
		{`,"records":{"8.8.8.8:53":"a"}`, "", nil, `"records":{"8.8.8.8:53":"a"}`},
	} {
		chain := b(c.records)
		if chain.Digest() != plain.Digest() {
			t.Errorf("%s: another way", c.records)
		}
		rest, its := discover.SplitItself(chain)
		if addr := its.Addr; c.addr == "" && addr.IsValid() || c.addr != "" && addr.String() != c.addr || !slices.Equal(its.Names, c.names) {
			t.Errorf("%s: %v under %v", c.records, addr, its.Names)
		}
		raw := string(rest.Carrier.Options)
		if c.left == "" && strings.Contains(raw, "records") || !strings.Contains(raw, c.left) {
			t.Errorf("%s: what is left is %s", c.records, raw)
		}
		with, err := discover.WithItself(rest, its)
		if err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(string(with.Carrier.Options), `"itself":`); has != (c.addr != "") {
			t.Errorf("%s: given to the carrier as %s", c.records, with.Carrier.Options)
		}
	}
}
