// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// portsGiven are the ports loopbackPort gave: one given once is not given again, or two
// ways of a server might be on the same.
var portsGiven sync.Map

// loopbackPort finds a port free on the loopback for both TCP and UDP. It is none that the
// system gives a connection for its own end (from 32768 on, on Linux): one made meanwhile
// might have it before the server does.
func loopbackPort(t *testing.T) int {
	t.Helper()
	for range 400 {
		port := 10000 + rand.IntN(20000)
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			continue
		}
		pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
		ln.Close()
		if err != nil {
			continue
		}
		pc.Close()
		if _, given := portsGiven.LoadOrStore(port, true); !given {
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

// serving waits until the server's ways in are served: what it does beside, as it starts, reading
// lists above all, takes a busy machine now less than 100 ms and now more.
func serving(t *testing.T, s *server.Server) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		ways := s.Ways()
		if !slices.ContainsFunc(ways, func(w server.WayView) bool { return w.State != "serving" && w.State != "off" }) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server's ways: %+v", ways)
		}
	}
}

// startUsersServer runs a server from a configuration file, with a TLS and
// a DNS way in on the loopback, and returns it.
func startUsersServer(t *testing.T, ctx context.Context, users ...server.User) *server.Server {
	t.Helper()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, dnsPort := loopbackPort(t), loopbackPort(t)
	for dnsPort == tlsPort {
		// The first was let go, and could be had again.
		dnsPort = loopbackPort(t)
	}
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test"},
			{Type: server.InboundDNS, Listen: fmt.Sprintf("127.0.0.1:%d", dnsPort), Zone: zone, Resolvers: []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}},
		},
		Users: users,
		State: "state.json",
	}
	path := filepath.Join(dir, "config.json")
	if err := f.WriteFile(path); err != nil {
		t.Fatal(err)
	}
	s, err := server.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- s.Run(sctx) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("the server: %v", err)
		}
	})
	serving(t, s)
	return s
}

// A way the user waited for, and then called connecting off, counts as one
// that did not connect, here and in what the server is told, with how far it
// got: told once a way connects, the application having been closed
// meanwhile. One called off at once says nothing.
func TestAWayGivenUpIsReported(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	hemn, _ := server.NewUser("hemn")
	s := startUsersServer(t, ctx, hemn)
	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	// A way that takes the connection and the hello, and never answers.
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	go func() {
		for {
			c, err := silent.Accept()
			if err != nil {
				return
			}
			go io.Copy(io.Discard, c)
		}
	}()
	var opts map[string]any
	json.Unmarshal(p.Chains[0].Session.Options, &opts)
	opts["server"] = silent.Addr().String()
	stage := *p.Chains[0].Session
	stage.Options, _ = json.Marshal(opts)
	stuck := p.Chains[0]
	stuck.Session = &stage

	dir := t.TempDir()
	run := func(chains []config.Chain, do func(*engine.Engine)) {
		mem, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		eng := engine.New(engine.Config{Registry: builtin.Registry(), Network: func() string { return "mobile 432-35" }, Memory: mem})
		ectx, stop := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() { eng.Run(ectx); close(stopped) }()
		defer func() { stop(); <-stopped }()
		settings := config.DefaultSettings()
		settings.SOCKS5.Listen = "127.0.0.1:0"
		settings.Health.Targets = nil
		settings.Discovery.Enabled = false
		q := p
		q.Chains = chains
		if err := eng.Connect(ctx, q, settings, engine.ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		do(eng)
	}
	givenUp := func(after time.Duration) func(*engine.Engine) {
		return func(eng *engine.Engine) {
			time.Sleep(after)
			if err := eng.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	run([]config.Chain{stuck}, givenUp(700*time.Millisecond))
	run([]config.Chain{stuck}, givenUp(3300*time.Millisecond))
	var got []server.Report
	told := func(reports int) func(*engine.Engine) {
		return func(eng *engine.Engine) {
			for range 500 {
				if got = s.Reports(0, time.Time{}); len(got) >= reports {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err := eng.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	run([]config.Chain{p.Chains[0]}, told(1))
	if len(got) != 1 || len(got[0].Tries) != 1 {
		t.Fatalf("the server was told: %+v", got)
	}
	up := got[0].Tries[0]
	if up.OK || up.Why != "given_up" || up.Phases["connect"] == 0 || up.Phases["answer"] != 0 || up.Phases["handshake"] != 0 {
		t.Errorf("the way given up: %+v", up)
	}
	// What became of the way that connected is told the next time: it was
	// let go soon.
	run([]config.Chain{p.Chains[0]}, told(2))
	if len(got) != 2 || len(got[1].Tries) != 1 {
		t.Fatalf("the server was told then: %+v", got)
	}
	ok := got[1].Tries[0]
	if !ok.OK || ok.Phases["answer"] == 0 || ok.Phases["handshake"] < ok.Phases["answer"] || ok.Fate != "healthy" {
		t.Errorf("the way that connected: %+v", ok)
	}
}

// A user's link has every way the server has; the engine connects over
// one, and shows what the server says of the user's account.
func TestTheEngineShowsTheAccount(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	body := bytes.Repeat([]byte("a user's own traffic "), 4096)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) }))
	defer origin.Close()

	hemn, _ := server.NewUser("hemn")
	hemn.Quota, hemn.Expires = 50e9, "2027-01-31"
	s := startUsersServer(t, ctx, hemn)
	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}

	eng := engine.New(engine.Config{Registry: builtin.Registry()})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stop(); <-stopped }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{strings.TrimPrefix(origin.URL, "http://")}
	settings.Discovery.Enabled = false
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	var st engine.Status
	for {
		st = eng.Status()
		if st.State == engine.StateConnected && st.Account != nil {
			break
		}
		if st.State == engine.StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st.Chain != "relay > tls:whole > direct" {
		t.Errorf("connected over %s, not the first way", st.Chain)
	}
	a := st.Account
	if a.Name != "hemn" || a.Quota != 50e9 || !a.Expires.Equal(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) || a.Checked.IsZero() {
		t.Errorf("the account: %+v", a)
	}
	if got := fetchThroughSOCKS5(t, ctx, st.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("%d bytes of %d", len(got), len(body))
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if st := eng.Status(); st.Account != nil {
		t.Errorf("the account outlived the connection: %+v", st.Account)
	}
}

// A user the server turns away on every way is not tried again and again:
// the engine stops, and says why.
func TestARefusedUserIsNotTriedAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	zed, _ := server.NewUser("zed")
	zed.Expires = "2020-01-01"
	s := startUsersServer(t, ctx, zed)
	link, _ := s.UserLink("zed")
	p, _ := config.DecodeLink(link)

	eng := engine.New(engine.Config{Registry: builtin.Registry()})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stop(); <-stopped }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Discovery.Enabled = false
	began := time.Now()
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{KeepTrying: true}); err != nil {
		t.Fatal(err)
	}
	for {
		st := eng.Status()
		if st.State == engine.StateFailed {
			if st.Refusal != "expired" || !strings.Contains(st.Error, "time has run out") {
				t.Errorf("failed with %q: %s", st.Refusal, st.Error)
			}
			t.Logf("given up after %v", time.Since(began).Round(time.Millisecond))
			return
		}
		if ctx.Err() != nil {
			t.Fatalf("still %s: %s", st.StateName, st.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// The engine tells the server how the ways did, unless it is told not to:
// what became of one that connected, a minute on or once it is let go, over
// the next connection.
func TestTheEngineReportsHowTheWaysDid(t *testing.T) {
	for _, off := range []bool{false, true} {
		t.Run(fmt.Sprintf("off=%v", off), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
			defer origin.Close()
			hemn, _ := server.NewUser("hemn")
			s := startUsersServer(t, ctx, hemn)
			link, err := s.UserLink("hemn")
			if err != nil {
				t.Fatal(err)
			}
			p, err := config.DecodeLink(link)
			if err != nil {
				t.Fatal(err)
			}
			mem, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			eng := engine.New(engine.Config{Registry: builtin.Registry(), Network: func() string { return "mobile 432-35" }, Memory: mem})
			ectx, stop := context.WithCancel(ctx)
			stopped := make(chan struct{})
			go func() { eng.Run(ectx); close(stopped) }()
			defer func() { stop(); <-stopped }()

			settings := config.DefaultSettings()
			settings.SOCKS5.Listen = "127.0.0.1:0"
			settings.Health.Targets = []string{strings.TrimPrefix(origin.URL, "http://")}
			settings.Discovery.Enabled = false
			settings.NoReport = off
			if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
				t.Fatal(err)
			}
			connected := func() {
				for eng.Status().State != engine.StateConnected {
					if st := eng.Status(); st.State == engine.StateFailed || ctx.Err() != nil {
						t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
					}
					time.Sleep(20 * time.Millisecond)
				}
			}
			connected()
			if err := eng.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}
			if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
				t.Fatal(err)
			}
			connected()
			var got []server.Report
			for range 100 {
				if got = s.Reports(0, time.Time{}); len(got) > 0 {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if off {
				if len(got) != 0 {
					t.Errorf("reports sent when told not to: %+v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("%d reports", len(got))
			}
			r := got[0]
			if r.User != "hemn" || r.Operator != "432-35" || r.Engine == "" || len(r.Tries) == 0 {
				t.Fatalf("the report: %+v", r)
			}
			ok := r.Tries[len(r.Tries)-1]
			if ok.Way != "tls" || ok.Form != "whole" || !ok.OK || ok.Port == 0 || ok.Fate != "healthy" || ok.LivedMS < 0 {
				t.Errorf("the way that connected: %+v", ok)
			}
			// The server was asked how its ways did, and the answer kept.
			for range 100 {
				if _, kept := mem.RecallHints(p.Chains[0].Peer()); kept {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Error("no hints kept")
		})
	}
}
