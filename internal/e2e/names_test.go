// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/builtin"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/engine"
	"github.com/iprodev/novracore/server"
)

type namesMemory map[string][]netip.Addr

func (m namesMemory) RememberNames(host string, a []netip.Addr) error { m[host] = a; return nil }
func (m namesMemory) RecallNames(host string) []netip.Addr            { return m[host] }

// A server known by a name whose lookup fails (no such host, as a network
// in trouble says) is reached at the name's last good address, and
// without one the way fails at once, saying why.
func TestANameThatCannotBeLookedUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	port := loopbackPort(t)
	hemn, _ := server.NewUser("hemn")
	f := &server.File{
		Exit:     server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", port), Address: fmt.Sprintf("novra-server.test:%d", port), Name: "novra.test", Forms: []string{config.FormWhole}}},
		Users:    []server.User{hemn},
		State:    "state.json",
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
	var opts map[string]any
	json.Unmarshal(p.Chains[0].Session.Options, &opts)
	if opts["server"] != fmt.Sprintf("novra-server.test:%d", port) {
		t.Fatalf("the link's server: %v", opts["server"])
	}
	echo := echoServer(t)

	run := func(memory namesMemory) (*engine.Engine, func()) {
		eng := engine.New(engine.Config{Registry: builtin.Registry(), Logger: e2eLogger(), Network: func() string { return "test" }})
		eng.Names().Ask = func(context.Context, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "no such host", Name: "novra-server.test", IsNotFound: true}
		}
		eng.Names().Memory = memory
		ectx, stopEngine := context.WithCancel(ctx)
		stopped := make(chan struct{})
		go func() { eng.Run(ectx); close(stopped) }()
		return eng, func() { stopEngine(); <-stopped }
	}
	settings := config.DefaultSettings()
	settings.SOCKS5.Listen = "127.0.0.1:0"
	settings.Health.Targets = []string{echo}
	settings.Discovery.Enabled = false
	settings.Ways = config.WaysSettings{Mode: config.WaysOne}

	// Nothing known: the way fails, and says the name was not found.
	eng, end := run(namesMemory{})
	start := time.Now()
	err = eng.Connect(ctx, p, settings, engine.ConnectOptions{})
	if err == nil {
		for st := eng.Status(); st.StateName == "connecting"; st = eng.Status() {
			time.Sleep(100 * time.Millisecond)
		}
	}
	st := eng.Status()
	end()
	if st.StateName == "connected" {
		t.Fatal("connected with no address for the name")
	}
	t.Logf("without an address: %s after %v (%v)", st.StateName, time.Since(start).Round(100*time.Millisecond), st.Error)

	// Known from before: the way connects there, and carries.
	eng, end = run(namesMemory{"novra-server.test": {netip.MustParseAddr("127.0.0.1")}})
	defer end()
	if err := eng.Connect(ctx, p, settings, engine.ConnectOptions{}); err != nil {
		t.Fatal(err)
	}
	b := &holdBench{eng: eng, echo: echo, socks: waitConnected(t, ctx, eng, "").SOCKS5}
	if !b.ask() {
		t.Error("nothing came back through the tunnel")
	}
}
