// SPDX-License-Identifier: AGPL-3.0-or-later

package check

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/server"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// A server with a TLS way that is open and an XHTTP way behind a port no
// one answers on: the first works and reaches out, the second is refused;
// a user turned off is told apart.
func TestLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	priv, _, _ := server.GenerateKey()
	if err := os.WriteFile(filepath.Join(dir, "server.key"), []byte(server.FormatKey(priv)), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsPort, shut := freePort(t), freePort(t)
	hemn, _ := server.NewUser("hemn")
	off, _ := server.NewUser("off")
	off.Disabled = true
	f := &server.File{
		Exit: server.Exit{AllowPrivate: true},
		Inbounds: []server.Inbound{
			{Type: server.InboundTLS, Listen: fmt.Sprintf("127.0.0.1:%d", tlsPort), Address: fmt.Sprintf("127.0.0.1:%d", tlsPort), Name: "novra.test", Forms: []string{config.FormWhole}},
		},
		Users: []server.User{hemn, off},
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
	serving(t, s)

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

	link, err := s.UserLink("hemn")
	if err != nil {
		t.Fatal(err)
	}
	p, err := config.DecodeLink(link)
	if err != nil {
		t.Fatal(err)
	}
	// A second way: the same, at a port nothing answers on.
	closed := p.Chains[0]
	stage := *closed.Session
	stage.Options = []byte(fmt.Sprintf(`%s`, replaceServer(t, stage.Options, fmt.Sprintf("127.0.0.1:%d", shut))))
	closed.Session = &stage
	p.Chains = append(p.Chains, closed)
	two, err := config.EncodeLink(p)
	if err != nil {
		t.Fatal(err)
	}

	ways, err := Link(ctx, two, Options{Timeout: 5 * time.Second, Out: echo.Addr().String()})
	if err != nil {
		t.Fatal(err)
	}
	if len(ways) != 2 {
		t.Fatalf("ways: %+v", ways)
	}
	if w := ways[0]; !w.OK || !w.Out || w.Kind != "tls" || w.Form != config.FormWhole || w.MS <= 0 || w.Server != fmt.Sprintf("127.0.0.1:%d", tlsPort) {
		t.Errorf("the open way: %+v", w)
	}
	if w := ways[1]; w.OK || w.Reason != "refused" {
		t.Errorf("the shut way: %+v", w)
	}

	offLink, err := s.UserLink("off")
	if err != nil {
		t.Fatal(err)
	}
	ways, err = Link(ctx, offLink, Options{Timeout: 5 * time.Second, Out: "-"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ways) != 1 || ways[0].OK || ways[0].Reason != "user" {
		t.Errorf("a user turned off: %+v", ways)
	}
}

func replaceServer(t *testing.T, raw []byte, server string) string {
	t.Helper()
	var m map[string]any
	if err := jsonUnmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["server"] = server
	out, _ := jsonMarshal(m)
	return string(out)
}

var (
	jsonUnmarshal = json.Unmarshal
	jsonMarshal   = json.Marshal
)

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
