// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/transport"
)

// pipeTunnel hands every stream to a relay server running in-process.
type pipeTunnel struct{ srv *relay.Server }

func (p pipeTunnel) Name() string                       { return "pipe" }
func (p pipeTunnel) Capabilities() transport.Capability { return transport.CapTunnel }
func (p pipeTunnel) Close() error                       { return nil }
func (p pipeTunnel) OpenStream(context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); p.srv.Handle(context.Background(), b) }()
	return a, nil
}

func echoServer(t *testing.T) transport.Address {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	a, _ := transport.ParseAddress(ln.Addr().String())
	return a
}

func TestRelayExit(t *testing.T) {
	below := pipeTunnel{srv: &relay.Server{Policy: relay.Policy{AllowPrivate: true}}}
	st, err := RelaySpec.New(context.Background(), transport.Env{}, below, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialer := st.(transport.StreamDialer)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialer.DialStream(ctx, echoServer(t))
	if err != nil {
		t.Fatalf("DialStream: %v", err)
	}
	defer conn.Close()
	go conn.Write([]byte("through the tunnel"))
	got := make([]byte, 18)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "through the tunnel" {
		t.Errorf("echo = %q, %v", got, err)
	}

	// The server's refusal surfaces as a dial code.
	strict := pipeTunnel{srv: &relay.Server{}}
	st, _ = RelaySpec.New(context.Background(), transport.Env{}, strict, nil)
	_, err = st.(transport.StreamDialer).DialStream(ctx, echoServer(t))
	if code := transport.CodeOf(err); code != transport.DialNotAllowed {
		t.Errorf("strict relay: %v, want not allowed", err)
	}
}

func TestExitNeedsATunnel(t *testing.T) {
	if _, err := SOCKS5Spec.New(context.Background(), transport.Env{}, nil, nil); err == nil {
		t.Error("exit accepted a stage below without a tunnel")
	}
	if _, err := RelaySpec.New(context.Background(), transport.Env{}, pipeTunnel{}, []byte(`{"bogus":1}`)); err == nil {
		t.Error("exit accepted unknown options")
	}
}
