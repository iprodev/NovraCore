// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/control"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/server"
)

// noTXT is a resolver in front of the tunnel's server that passes every
// query on but those for TXT records, which it drops: where TXT is blocked.
func noTXT(t *testing.T, upstream *net.UDPAddr) string {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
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
			if err != nil || q.Type == dnsmessage.TypeTXT {
				continue
			}
			query := append([]byte(nil), buf[:n]...)
			go func() {
				back, err := net.DialUDP("udp", nil, upstream)
				if err != nil {
					return
				}
				defer back.Close()
				back.Write(query)
				back.SetReadDeadline(time.Now().Add(5 * time.Second))
				resp := make([]byte, 4096)
				m, err := back.Read(resp)
				if err == nil {
					front.WriteToUDP(resp[:m], from)
				}
			}()
		}
	}()
	return front.LocalAddr().String()
}

// The settings' DNS tunnel: the user's resolvers are asked beside a
// chain's own, or in their place; one left out is not asked, at once; and
// in auto, a resolver that does not let TXT through is asked in AAAA,
// which is remembered for the network, so that the next connection starts
// there. engine.resolvers says how each fares.
func TestTheUsersResolversAndRecordTypes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	body := []byte("over the user's resolvers")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(body) }))
	defer origin.Close()
	udp, _, pub := startServer(t, ctx, server.ModeRelay, "")
	working := udp.String()
	silent := silentResolver(t)
	blocking := noTXT(t, udp)

	p, err := server.ClientProfile(server.LinkOptions{Zone: zone, PublicKey: pub, Resolvers: []string{silent}})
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
	settings.Discovery.Enabled = false
	settings.DNSTunnel = config.DNSTunnelSettings{Resolvers: []string{working}}

	logged := &lockedBuffer{}
	eng := engine.New(engine.Config{
		Registry: builtin.Registry(), Memory: st,
		Logger:  slog.New(slog.NewTextHandler(logged, &slog.HandlerOptions{Level: slog.LevelInfo})),
		Network: func() string { return "192.0.2.0/24" },
	})
	ectx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stop(); <-stopped }()
	api := &control.Server{Engine: eng, Store: st}

	connect := func() engine.Status {
		t.Helper()
		began := time.Now()
		if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		for {
			status := eng.Status()
			if status.State == engine.StateConnected {
				return status
			}
			if status.State == engine.StateFailed || time.Since(began) > 90*time.Second {
				t.Fatalf("the engine is %s: %s\n%s", status.StateName, status.Error, logged)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	resolvers := func() map[string]engine.ResolverStatus {
		t.Helper()
		raw, err := api.Call(ctx, control.MethodResolvers, nil)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]engine.ResolverStatus{}
		for _, r := range raw.(control.ResolversResult).Resolvers {
			out[r.Address] = r
		}
		return out
	}

	// Added: the chain's own, which never answers, and the user's.
	status := connect()
	if got := fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("through the user's resolver: %q", got)
	}
	got := resolvers()
	if len(got) != 2 || got[working].Answered == 0 || got[working].Record != "txt" || got[silent].Answered != 0 {
		t.Errorf("the resolvers: %+v", got)
	}
	// One left out, while connected: it is not asked from then on.
	off := settings
	off.DNSTunnel.Off = []string{silent}
	params, _ := json.Marshal(control.SettingsParams{Settings: off})
	if _, err := api.Call(ctx, control.MethodSettingsPut, params); err != nil {
		t.Fatal(err)
	}
	before := resolvers()[silent].Sent
	fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL)
	if after := resolvers()[silent]; !after.Off || after.Alive || after.Sent != before {
		t.Errorf("the resolver left out: %+v, asked %d times before", after, before)
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// In the place of the chain's own; and one that lets no TXT through,
	// asked in AAAA.
	settings.DNSTunnel = config.DNSTunnelSettings{Resolvers: []string{blocking}, Mode: config.DNSReplace}
	status = connect()
	if got := fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("through the resolver that blocks TXT: %q", got)
	}
	got = resolvers()
	if len(got) != 1 || got[blocking].Record != "aaaa" || got[blocking].Answered == 0 {
		t.Errorf("the resolvers in place of the chain's own: %+v\n%s", got, logged)
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}
	if hints := st.RecallFound(p.ID, "192.0.2.0/24", "rt "+p.Chains[0].Digest()); len(hints) != 1 || hints[0] != blocking+"="+"aaaa" {
		t.Errorf("remembered for the network: %v", hints)
	}

	// The next time it starts in AAAA.
	moved := strings.Count(logged.String(), "does not carry this record type")
	status = connect()
	if got := fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("the second time: %q", got)
	}
	if n := strings.Count(logged.String(), "does not carry this record type"); n != moved {
		t.Errorf("moved to another type again:\n%s", logged)
	}
	if err := eng.Disconnect(ctx); err != nil {
		t.Fatal(err)
	}

	// Everything in A records.
	settings.DNSTunnel.Record = "a"
	status = connect()
	if got := fetchThroughSOCKS5(t, ctx, status.SOCKS5, origin.URL); !bytes.Equal(got, body) {
		t.Errorf("in A records: %q", got)
	}
	if got := resolvers(); got[blocking].Record != "" && got[blocking].Record != "a" {
		t.Errorf("in A records: %+v", got)
	}
}
