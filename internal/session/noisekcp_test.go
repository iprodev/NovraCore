// SPDX-License-Identifier: AGPL-3.0-or-later

package session_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/dnswire"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/transport"
)

const zone = "t.example.com"

// startServer runs a DNS tunnel server whose streams echo their input.
func startServer(t *testing.T, profile dnswire.Profile, protocol string) (addr string, public []byte) {
	t.Helper()
	priv, pub, err := noise.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	z, _ := dnswire.ParseZone(zone)
	srv, err := dnswire.NewServer(conn, dnswire.ServerConfig{Zone: z, Profile: profile, ResponseDelay: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	prologue, _ := session.PrologueFor(protocol)

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); srv.Serve(ctx) }()
	go func() {
		defer wg.Done()
		cfg := session.ServerConfig{PrivateKey: priv, Prologue: prologue, MTU: srv.MaxPacketSize()}
		session.Serve(ctx, srv.Sessions(), cfg, func(_ context.Context, c net.Conn) { io.Copy(c, c) })
	}()
	t.Cleanup(func() { cancel(); wg.Wait() })
	return conn.LocalAddr().String(), pub
}

func newClient(t *testing.T, addr string, key []byte, profile, protocol string) transport.Tunneler {
	t.Helper()
	ctx := context.Background()
	env := transport.Env{}
	opts := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

	c, err := carrier.DNSSpec.New(ctx, env, nil, opts(map[string]any{"resolvers": []string{addr}}))
	if err != nil {
		t.Fatal(err)
	}
	w, err := dnswire.StageSpec.New(ctx, env, c, opts(map[string]any{"zone": zone, "profile": profile}))
	if err != nil {
		t.Fatal(err)
	}
	s, err := session.NoiseKCPSpec.New(ctx, env, w, opts(map[string]any{
		"server_key": noise.FormatKey(key), "protocol": protocol,
	}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s.(transport.Tunneler)
}

func TestStreamsOverDNS(t *testing.T) {
	cases := []struct {
		profile  dnswire.Profile
		protocol string
	}{
		{dnswire.Native, session.ProtocolNovra},
		{dnswire.Compat, session.ProtocolDnstt},
	}
	for _, tc := range cases {
		t.Run(tc.profile.Name()+"/"+tc.protocol, func(t *testing.T) {
			addr, key := startServer(t, tc.profile, tc.protocol)
			client := newClient(t, addr, key, tc.profile.Name(), tc.protocol)

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			var wg sync.WaitGroup
			errs := make(chan error, 4)
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					errs <- echo(ctx, client, bytes.Repeat([]byte{byte('a' + i)}, 16<<10))
				}(i)
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				if err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func echo(ctx context.Context, client transport.Tunneler, payload []byte) error {
	stream, err := client.OpenStream(ctx)
	if err != nil {
		return err
	}
	defer stream.Close()
	if dl, ok := ctx.Deadline(); ok {
		stream.SetDeadline(dl)
	}
	go stream.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		return fmt.Errorf("read echo: %w", err)
	}
	if !bytes.Equal(got, payload) {
		return fmt.Errorf("echo differs")
	}
	return nil
}

func TestWrongServerKeyFails(t *testing.T) {
	addr, _ := startServer(t, dnswire.Native, session.ProtocolNovra)
	_, otherKey, _ := noise.GenerateKey()
	client := newClient(t, addr, otherKey, "native", session.ProtocolNovra)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.OpenStream(ctx); err == nil {
		t.Fatal("OpenStream succeeded against a server with a different key")
	}
}
