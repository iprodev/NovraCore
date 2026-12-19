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

// Where ways keep being lost, the engine says so, and keeps no new way
// ready beside the one in use while it is: each would be one more
// connection lost; what is asked through the tunnel is answered all the
// same, the session moving to a way of another kind each time the one in
// use goes silent.
//
// The server's TLS and XHTTP ways are reached through four addresses, and
// at every one each connection fades 22 seconds after it is made: not
// young (no kind rests, nothing is left), but lost again and again, as on
// a network in trouble.
func TestUnsteadyKeepsNoNewWayReady(t *testing.T) {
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

	start := time.Now()
	for !eng.Status().Guarded {
		if time.Since(start) > 90*time.Second {
			st := eng.Status()
			t.Fatalf("not guarded: %s, %s, extra %v, steadiness %q", st.StateName, st.Chain, st.Extra, st.Steadiness)
		}
		b.ask()
		time.Sleep(300 * time.Millisecond)
	}
	t.Logf("guarded after %v", time.Since(start).Round(100*time.Millisecond))
	extras := len(eng.Status().Extra)
	most := extras
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if n := len(eng.Status().Extra); n > most {
				most = n
			}
		}
	}()
	answered, asked := b.askFor(30 * time.Second)
	<-watched
	if most > extras {
		t.Errorf("a way was kept ready while the network was unsteady: %d, then %d", extras, most)
	}
	if answered*3 < asked*2 {
		t.Errorf("answered %d of %d", answered, asked)
	}
}
