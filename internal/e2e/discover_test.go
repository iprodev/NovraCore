// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/discover"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// lockedBuffer is a buffer the engine's goroutines may write to.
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

// A profile whose only resolver never answers, as where it is blocked, on
// a network whose own resolver reaches the tunnel's server: the engine
// finds that one, connects over it, and remembers it for that network,
// so that the next time it starts from it and searches no more. A search
// asked for through the API finds it too, says how it goes, and with
// "keep" puts it into the profile.
func TestTheEngineFindsResolvers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	body := []byte("found by a search")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) }))
	defer origin.Close()
	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")
	working := udp.String()

	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{silentResolver(t)}})
	if err != nil {
		t.Fatal(err)
	}
	p = atTestRate(t, p)
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutProfile(p, false); err != nil {
		t.Fatal(err)
	}
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{strings.TrimPrefix(origin.URL, "http://")}
	// Only the network's own: no resolver on the internet is asked.
	settings.Discovery.Lists = []string{"system"}
	if err := st.PutSettings(settings); err != nil {
		t.Fatal(err)
	}

	logged := &lockedBuffer{}
	eng := engine.New(engine.Config{
		Registry: builtin.Registry(), Memory: st,
		Logger:    slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Network:   func() string { return "192.0.2.0/24" },
		Resolvers: func() []string { return []string{working} },
	})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stop(); <-stopped }()

	connect := func() engine.Status {
		t.Helper()
		began := time.Now()
		if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		for {
			status := eng.Status()
			if status.State == engine.StateConnected {
				t.Logf("connected after %v", time.Since(began).Round(time.Millisecond))
				return status
			}
			if status.State == engine.StateFailed || time.Since(began) > 60*time.Second {
				t.Fatalf("the engine is %s: %s\n%s", status.StateName, status.Error, logged)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	status := connect()
	if got := fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("through the resolver found: %q", got)
	}
	if got := st.RecallFound(p.ID, "192.0.2.0/24", p.Chains[0].Digest()); len(got) != 1 || got[0] != working {
		t.Errorf("remembered for the network: %v", got)
	}
	for _, line := range []string{"looking for others", "found resolvers that carry the tunnel"} {
		if strings.Count(logged.String(), line) != 1 {
			t.Errorf("the log says %q %d times:\n%s", line, strings.Count(logged.String(), line), logged)
		}
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// The next time it starts from what it found, and searches no more.
	connect()
	if n := strings.Count(logged.String(), "looking for others"); n != 1 {
		t.Errorf("searched %d times in all", n)
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// Asked through the API, with "keep".
	api := &control.Server{Engine: eng, Store: st}
	sub := eng.Subscribe()
	defer sub.Cancel()
	params, _ := json.Marshal(control.ScanParams{Profile: p.ID, Keep: true})
	if _, err := api.Call(ctx, control.MethodScanStart, params); err != nil {
		t.Fatal(err)
	}
	if _, err := api.Call(ctx, control.MethodScanStart, params); err == nil {
		t.Error("a second search began beside the first")
	}
	var last *engine.ScanUpdate
	for last == nil || last.State == "searching" {
		select {
		case u := <-sub.C:
			if u.Scan != nil {
				last = u.Scan
			}
		case <-ctx.Done():
			t.Fatal("the search did not end")
		}
	}
	if last.State != "done" || len(last.Found) != 1 || last.Found[0].Resolver != working || last.Done != 2 || last.Total != 2 {
		t.Fatalf("the search ended with %+v", last)
	}
	kept, err := st.Profile(p.ID)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := discover.TunnelOf(kept.Chains[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(tun.Resolvers) != 2 || tun.Resolvers[0] != working {
		t.Errorf("the profile's resolvers after the search: %v", tun.Resolvers)
	}
	// What was remembered of the chain went over to it as it now is.
	if got := st.Recall(p.ID, "192.0.2.0/24"); got != kept.Chains[0].Digest() {
		t.Errorf("remembered as connected there: %q, not the chain as it now is", got)
	}
	if got := st.RecallFound(p.ID, "192.0.2.0/24", kept.Chains[0].Digest()); len(got) != 1 || got[0] != working {
		t.Errorf("remembered as found there: %v", got)
	}
	// A profile that does not run over DNS has nothing to search for.
	warp := p
	warp.ID, warp.Chains = "other", warp.Chains[:0]
	if err := eng.Scan(warp, settings, engine.ScanOptions{Chain: -1}); err != engine.ErrNoDNS {
		t.Errorf("a search for a profile with no DNS tunnel: %v", err)
	}
}

// Where no resolver reaches the server, the search says so, once, and is
// not made again on that network for a while. One that nobody answers at all
// tells nothing of the resolvers, and the next try makes it again.
func TestASearchThatFindsNothing(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resolver func(*testing.T) string
		said     [2]string
		searched int
	}{
		{"the network's own answers, and does not carry it", refusingResolver, [2]string{"no resolver was found that carries the tunnel", "it was searched for a short while ago"}, 1},
		{"nobody answers", silentResolver, [2]string{"not one resolver answered the search", "not one resolver answered the search"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			_, _, pub := startServer(t, ctx, server.ModeRelay, "")
			p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{silentResolver(t)}})
			if err != nil {
				t.Fatal(err)
			}
			p = atTestRate(t, p)
			settings := config.DefaultSettings()
			settings.SOCKS5.Listen = "127.0.0.1:0"
			settings.Discovery.Lists = []string{"system"}
			logged := &lockedBuffer{}
			own := tc.resolver(t)
			eng := engine.New(engine.Config{
				Registry:  builtin.Registry(),
				Logger:    slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug})),
				Network:   func() string { return "198.51.100.0/24" },
				Resolvers: func() []string { return []string{own} },
			})
			ectx, stop := context.WithCancel(ctx)
			stopped := make(chan struct{})
			go func() { eng.Run(ectx); close(stopped) }()
			defer func() { stop(); <-stopped }()
			// Each attempt is given up once it is past the search: a chain whose
			// resolvers do not answer takes a minute to fail.
			for i, said := range tc.said {
				if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
					t.Fatal(err)
				}
				times := 1
				if i > 0 && said == tc.said[0] {
					times = 2
				}
				for strings.Count(logged.String(), said) < times {
					if ctx.Err() != nil {
						t.Fatalf("the log does not say %q %d times:\n%s", said, times, logged)
					}
					time.Sleep(50 * time.Millisecond)
				}
				if err := eng.Disconnect(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if n := strings.Count(logged.String(), "looking for others"); n != tc.searched {
				t.Errorf("searched %d times:\n%s", n, logged)
			}
		})
	}
}
