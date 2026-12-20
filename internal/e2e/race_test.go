// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/server"
)

// remembered is the engine's memory in a map.
type remembered struct {
	mu sync.Mutex
	m  map[string]string
}

func (r *remembered) Recall(profile, network string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.m[profile]
}

func (r *remembered) Remember(profile, network, chain string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[profile] = chain
	return nil
}

// A profile whose first chain gets no answer at all, as where its
// resolvers are blocked, and whose second works: the engine starts the
// second beside the first after the first's head start, and is connected
// over it in seconds, not after the first has given up, which takes a
// minute.
func TestABlockedChainDoesNotHoldUpTheNext(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	body := bytes.Repeat([]byte("through the second chain "), 1024)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) }))
	defer origin.Close()
	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")

	blocked, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{silentResolver(t)}})
	if err != nil {
		t.Fatal(err)
	}
	blocked = atTestRate(t, blocked)
	working, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{udp.String()}})
	if err != nil {
		t.Fatal(err)
	}
	working = atTestRate(t, working)
	p := blocked
	p.Chains = append(p.Chains, working.Chains...)

	memory := &remembered{m: map[string]string{}}
	eng := engine.New(engine.Config{Registry: builtin.Registry(), Memory: memory})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stop(); <-stopped }()

	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{strings.TrimPrefix(origin.URL, "http://")}
	// This is of racing: the blocked chain is not to search for others.
	settings.Discovery.Enabled = false
	began := time.Now()
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	var status engine.Status
	for {
		status = eng.Status()
		if status.State == engine.StateConnected {
			break
		}
		if status.State == engine.StateFailed || time.Since(began) > 30*time.Second {
			t.Fatalf("after %v the engine is %s: %s", time.Since(began).Round(time.Millisecond), status.StateName, status.Error)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Logf("connected over %s after %v", status.Chain, time.Since(began).Round(time.Millisecond))
	if got := memory.m[p.ID]; got != p.Chains[1].Digest() {
		t.Errorf("the chain remembered is not the second")
	}
	if got := fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("%d bytes of %d through the chain that won", len(got), len(body))
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
}
