// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/server"
)

// Where every connection is stopped again and again, whatever its kind and
// address, each is made again as it is, and a way is kept ready beside it:
// what is asked through the tunnel is answered all along, the engine staying
// connected.
//
// The server's TLS and XHTTP ways are reached through four addresses, and
// at every one each connection fades 22 seconds after it is made.
func TestWaysThatFadeAgainAndAgain(t *testing.T) {
	if testing.Short() {
		t.Skip("takes a minute")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, xPort := loopbackPort(t), loopbackPort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
			{Type: server.InboundXHTTP, Listen: fmt.Sprintf("127.0.0.1:%d", xPort), Address: fmt.Sprintf("127.0.0.1:%d", xPort), Name: "x.novra.test", Path: "/k3v9q2m7x1", Forms: []string{config.FormWhole}},
		},
		Users: []server.User{hemn},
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
	defer func() { stop(); <-done }()
	time.Sleep(100 * time.Millisecond)
	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	tlsAt, xAt := fmt.Sprintf("127.0.0.1:%d", tlsPort), fmt.Sprintf("127.0.0.1:%d", xPort)
	const life = 22 * time.Second
	fading := newFadingWay(t, "127.0.0.1:0", tlsAt, life)
	holds := []*fadingWay{newFadingWay(t, "127.0.0.2:0", xAt, life), newFadingWay(t, "127.0.0.3:0", tlsAt, life), newFadingWay(t, "127.0.0.4:0", xAt, life)}
	through := func(c config.Chain, addr string) config.Chain {
		var opts map[string]any
		json.Unmarshal(c.Session.Options, &opts)
		opts["server"] = addr
		stage := *c.Session
		stage.Options, _ = json.Marshal(opts)
		c.Session = &stage
		return c
	}
	tlsChain, xChain := p.Chains[0], p.Chains[1]
	p.Chains = []config.Chain{through(tlsChain, fading.addr()), through(xChain, holds[0].addr()), through(tlsChain, holds[1].addr()), through(xChain, holds[2].addr())}

	eng := engine.New(engine.Config{Registry: builtin.Registry(), Logger: e2eLogger(), Network: func() string { return "test" }})
	ectx, stopEngine := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { eng.Run(ectx); close(stopped) }()
	defer func() { stopEngine(); <-stopped }()
	echo := echoServer(t)
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo}
	settings.Discovery.Enabled = false
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	b := &holdBench{eng: eng, echo: echo, socks: waitConnected(t, ctx, eng, "").SOCKS5}

	stopWatch := make(chan struct{})
	watched := make(chan struct{})
	var stalled, looked, down, ready int
	go func() {
		defer close(watched)
		for {
			select {
			case <-stopWatch:
				return
			case <-time.After(100 * time.Millisecond):
			}
			st := eng.Status()
			looked++
			if st.Stalled {
				stalled++
			}
			if st.State != engine.StateConnected {
				down++
			}
			if len(st.Extra) > 0 {
				ready++
			}
		}
	}()
	answered, asked := b.askFor(80 * time.Second)
	close(stopWatch)
	<-watched
	t.Logf("%d of %d answered; of %d looks, stalled in %d, not connected in %d, a way ready in %d", answered, asked, looked, stalled, down, ready)
	if answered*10 < asked*9 {
		t.Errorf("answered %d of %d", answered, asked)
	}
	if down > 0 {
		t.Errorf("not connected in %d of %d looks", down, looked)
	}
	if stalled*10 > looked {
		t.Errorf("stalled in %d of %d looks", stalled, looked)
	}
	if ready*2 < looked {
		t.Errorf("a way ready in %d of %d looks", ready, looked)
	}
}
