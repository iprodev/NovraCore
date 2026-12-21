// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// TestTheCandidatesOfARunningSearch: a search for more resolvers of a
// chain that runs asks no service that answers for it or is banned, and
// no candidate it asked within the hour.
func TestTheCandidatesOfARunningSearch(t *testing.T) {
	var all []carrier.Endpoint
	for _, r := range []string{"8.8.8.8", "tcp://8.8.4.4", "1.1.1.1", "9.9.9.9", "203.0.113.5", "tcp://203.0.113.5"} {
		e, _ := carrier.ParseResolver(r)
		all = append(all, e)
	}
	names := func(es []carrier.Endpoint) []string {
		var out []string
		for _, e := range es {
			out = append(out, e.String())
		}
		return out
	}
	var tried triedResolvers
	answering, banned := map[string]bool{"google": true}, map[string]bool{"quad9": true}
	got := names(tried.candidates("chain", all, answering, banned, nil))
	if want := []string{"1.1.1.1:53", "203.0.113.5:53", "tcp://203.0.113.5:53"}; !slices.Equal(got, want) {
		t.Fatalf("candidates %v, want %v", got, want)
	}
	tried.note("chain", all[2])
	if got := names(tried.candidates("chain", all, answering, banned, nil)); slices.Contains(got, "1.1.1.1:53") {
		t.Errorf("asked again within the hour: %v", got)
	}
	if got := names(tried.candidates("another chain", all, answering, banned, nil)); !slices.Contains(got, "1.1.1.1:53") {
		t.Errorf("not asked for another chain: %v", got)
	}
	tried.mu.Lock()
	tried.at["chain"][all[2]] = time.Now().Add(-dnsTriedFor)
	tried.mu.Unlock()
	if got := names(tried.candidates("chain", all, answering, banned, nil)); !slices.Contains(got, "1.1.1.1:53") {
		t.Errorf("not asked again after the hour: %v", got)
	}
}

// relayResolver is a resolver that passes queries on to target and its
// answers back: one service, by its own address.
func relayResolver(t *testing.T, target string) string {
	t.Helper()
	return relayResolverAt(t, net.IPv4(127, 0, 0, 1), target)
}

// relayResolverAt is relayResolver, at ip.
func relayResolverAt(t *testing.T, ip net.IP, target string) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	to, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := append([]byte(nil), buf[:n]...)
			go func() {
				up, err := net.DialUDP("udp", nil, to)
				if err != nil {
					return
				}
				defer up.Close()
				up.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := up.Write(q); err != nil {
					return
				}
				b := make([]byte, 4096)
				m, err := up.Read(b)
				if err == nil {
					pc.WriteTo(b[:m], from)
				}
			}()
		}
	}()
	return pc.LocalAddr().String()
}

// lockedLog is a log the engine's goroutines may write to.
type lockedLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// TestMoreServicesWhileFewAnswer: connected over DNS through the resolver
// of one service, with seven more on the network, the engine looks for
// more, a service at a time, until six services answer, and then looks no
// more.
func TestMoreServicesWhileFewAnswer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	dnsPort := freePort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundDNS, Listen: fmt.Sprintf("127.0.0.1:%d", dnsPort), Zone: "t.novra.test", Resolvers: []string{fmt.Sprintf("127.0.0.1:%d", dnsPort)}}},
		Users:    []server.User{hemn},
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
	defer func() { stop(); <-done }()
	time.Sleep(100 * time.Millisecond)

	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	target := fmt.Sprintf("127.0.0.1:%d", dnsPort)
	// The network's resolvers are at an address of their own: the system
	// gives resolvers by address, and the profile's own is not one of them.
	own := relayResolver(t, target)
	apart := net.IPv4(127, 0, 0, 2)
	if pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: apart}); err != nil {
		t.Skipf("no loopback address %v here: %v", apart, err)
	} else {
		pc.Close()
	}
	var network []string
	for i := 0; i < 7; i++ {
		network = append(network, relayResolverAt(t, apart, target))
	}
	if p.Chains[0], err = discover.WithResolvers(p.Chains[0], []string{own}); err != nil {
		t.Fatal(err)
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

	mem, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	logged := &lockedLog{}
	e := New(Config{
		Registry: builtin.Registry(), Memory: mem, Network: func() string { return "wifi:home" },
		Resolvers: func() []string { return network },
		Logger:    slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelInfo})),
	})
	e.dnsKeepEvery = 500 * time.Millisecond
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { e.Run(ectx); close(stopped) }()
	defer func() { stopEngine(); <-stopped }()
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo.Addr().String()}
	settings.Discovery.Enabled = true
	settings.Discovery.Lists = []string{"system"}
	if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	for st := e.Status(); st.State != StateConnected; st = e.Status() {
		if st.State == StateFailed || ctx.Err() != nil {
			t.Fatalf("the engine is %s: %s\n%s", st.StateName, st.Error, logged)
		}
		time.Sleep(20 * time.Millisecond)
	}
	services := func() []string {
		seen := map[string]bool{}
		for _, r := range e.Resolvers() {
			if r.Alive {
				seen[r.Service] = true
			}
		}
		return slices.Sorted(func(yield func(string) bool) {
			for s := range seen {
				if !yield(s) {
					return
				}
			}
		})
	}
	deadline := time.Now().Add(60 * time.Second)
	for len(services()) < dnsEnough {
		if time.Now().After(deadline) {
			t.Fatalf("after a minute the chain has %d services: %v\n%s", len(services()), services(), logged)
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(3 * time.Second) // more looks at the resolvers
	if got := services(); len(got) != dnsEnough {
		t.Errorf("the chain has %d services, want %d: %v", len(got), dnsEnough, got)
	}
	if n := strings.Count(logged.String(), "resolvers of few services answer"); n != 1 {
		t.Errorf("looked for more %d times:\n%s", n, logged)
	}
	conn, err := net.Dial("tcp", e.Status().SOCKS5)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := socksConnect(conn, echo.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if err := echoOnce(conn, "over six services"); err != nil {
		t.Fatal(err)
	}
}
