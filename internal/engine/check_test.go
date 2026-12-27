// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/server"
)

// While connected and calm, the other ways are checked now and then, and
// what came of it is noted: QUIC connects, a way whose port nothing
// answers does not. Not while the device saves (SetSaving), and not with
// ways.check off.
func TestCheckTheOtherWays(t *testing.T) {
	// Put back after the engines stopped (cleanups run last first).
	first, every, tell := checkFirst, checkEvery, tellEvery
	t.Cleanup(func() {
		checkFirst, checkEvery = first, every
		setKnobs(func() { tellEvery = tell })
	})
	setKnobs(func() { tellEvery = 200 * time.Millisecond })
	checkFirst, checkEvery = 200*time.Millisecond, [2]time.Duration{300 * time.Millisecond, 400 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, quicPort := freePort(t), freePort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
			{Type: server.InboundQUIC, Listen: fmt.Sprintf("127.0.0.1:%d", quicPort), Address: fmt.Sprintf("127.0.0.1:%d", quicPort), Name: "quic.novra.test"},
		},
		Users: []server.User{hemn},
		State: "state.json",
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
	serving(t, srv)
	link, err := srv.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	// A third way: TLS to another address, where nothing answers.
	var opts map[string]any
	json.Unmarshal(p.Chains[0].Session.Options, &opts)
	opts["server"] = fmt.Sprintf("127.0.0.2:%d", freePort(t))
	stage := *p.Chains[0].Session
	stage.Options, _ = json.Marshal(opts)
	dead := p.Chains[0]
	dead.Session = &stage
	p.Chains = append(p.Chains, dead) // the last, after one that begins with what is written for the network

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

	run := func(settings config.Settings, saving bool) *Engine {
		e := New(Config{Registry: builtin.Registry(), Network: func() string { return "wifi:home" }})
		e.SetSaving(saving)
		ectx, stopEngine := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() { e.Run(ectx); close(stopped) }()
		t.Cleanup(func() { stopEngine(); <-stopped })
		if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
			t.Fatal(err)
		}
		for st := e.Status(); st.State != StateConnected; st = e.Status() {
			if st.State == StateFailed || ctx.Err() != nil {
				t.Fatalf("the engine is %s: %s", st.StateName, st.Error)
			}
			time.Sleep(20 * time.Millisecond)
		}
		return e
	}
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo.Addr().String()}
	settings.Discovery.Enabled = false
	settings.Ways = config.WaysSettings{Mode: config.WaysOne}

	e := run(settings, false)
	if st := e.Status(); st.Chain != "relay > tls:whole > direct" {
		t.Fatalf("connected over %s", st.Chain)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		now := time.Now()
		q, d := e.tally("wifi:home", p.Chains[1], now), e.tally("wifi:home", dead, now)
		if q.OK >= 1 && d.Failed >= 1 {
			t.Logf("quic %+v, the dead way %+v", q, d)
			break
		}
		if now.After(deadline) {
			t.Fatalf("not checked: quic %+v, the dead way %+v", q, d)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The server is told of them too, not only of the way that connected.
	awaitThat(t, 20*time.Second, "the server was not told what the checks found", func() bool {
		quic, dead := false, false
		for _, r := range srv.Reports(0, time.Time{}) {
			for _, try := range r.Tries {
				quic = quic || try.Way == "quic" && try.OK && try.MS > 0
				dead = dead || try.Way == "tls" && !try.OK && try.Why == "refused"
			}
		}
		return quic && dead
	})

	// Saving, and turned off: no check.
	for name, run := range map[string]func() *Engine{
		"saving": func() *Engine { return run(settings, true) },
		"off": func() *Engine {
			off := settings
			off.Ways.Check = config.CheckOff
			return run(off, false)
		},
	} {
		e := run()
		time.Sleep(1500 * time.Millisecond)
		if q := e.tally("wifi:home", p.Chains[1], time.Now()); q.OK != 0 || q.Failed != 0 {
			t.Errorf("%s: quic checked: %+v", name, q)
		}
	}
}
