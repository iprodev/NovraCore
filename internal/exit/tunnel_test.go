// SPDX-License-Identifier: AGPL-3.0-or-later

package exit

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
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

// oldServer is a server of a version before framed connections: it
// answers them as it answers any command it does not know.
type oldServer struct {
	srv  *relay.Server
	asks *[]byte // the commands asked, in order
}

func (o oldServer) Name() string                       { return "old" }
func (o oldServer) Capabilities() transport.Capability { return transport.CapTunnel }
func (o oldServer) Close() error                       { return nil }
func (o oldServer) OpenStream(context.Context) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		// The whole request is read, as the old server read it.
		head := make([]byte, 2)
		if _, err := io.ReadFull(b, head); err != nil {
			return
		}
		dst, err := transport.ReadAddress(b)
		if err != nil {
			return
		}
		*o.asks = append(*o.asks, head[1])
		if head[1] == relay.CmdFramed {
			relay.WriteReply(b, transport.DialCommandNotSupported)
			return
		}
		o.srv.Handle(context.Background(), &replayed{Conn: b, first: transport.AppendAddress(head, dst)})
	}()
	return a, nil
}

// replayed gives back what was read from it first.
type replayed struct {
	net.Conn
	first []byte
}

func (r *replayed) Read(p []byte) (int, error) {
	if len(r.first) > 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}

// Connections of the relay exit can be half closed; a server too old for
// that is asked once and then the old way, and its connections work as
// they always have.
func TestRelayExitHalfClosesWhereTheServerCan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// A destination that answers once the request has ended.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				request, _ := io.ReadAll(c)
				c.Write(append([]byte("to the end: "), request...))
			}()
		}
	}()
	dst, _ := transport.ParseAddress(ln.Addr().String())
	policy := relay.Policy{AllowPrivate: true}

	st, err := RelaySpec.New(ctx, transport.Env{}, pipeTunnel{srv: &relay.Server{Policy: policy}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := st.(transport.StreamDialer).DialStream(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	half, ok := conn.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("a connection of the relay exit is a %T, which cannot be half closed", conn)
	}
	conn.Write([]byte("the request"))
	half.CloseWrite()
	if got, err := io.ReadAll(conn); string(got) != "to the end: the request" || err != nil {
		t.Errorf("the answer: %q, %v", got, err)
	}
	conn.Close()

	// The old server.
	var asks []byte
	var logged strings.Builder
	env := transport.Env{Logger: slog.New(slog.NewTextHandler(&logged, nil))}
	st, err = RelaySpec.New(ctx, env, oldServer{srv: &relay.Server{Policy: policy}, asks: &asks}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		conn, err := st.(transport.StreamDialer).DialStream(ctx, echoServer(t))
		if err != nil {
			t.Fatalf("through an old server: %v", err)
		}
		if _, ok := conn.(*relay.FramedConn); ok {
			t.Error("an old server's connection is framed")
		}
		go conn.Write([]byte("echo"))
		got := make([]byte, 4)
		if _, err := io.ReadFull(conn, got); err != nil || string(got) != "echo" {
			t.Errorf("through an old server: %q, %v", got, err)
		}
		conn.Close()
	}
	if want := []byte{relay.CmdFramed, relay.CmdConnect, relay.CmdConnect, relay.CmdConnect}; !bytes.Equal(asks, want) {
		t.Errorf("asked an old server %v, want %v", asks, want)
	}
	if n := strings.Count(logged.String(), "older version"); n != 1 {
		t.Errorf("said %d times that the server is old:\n%s", n, logged.String())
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
