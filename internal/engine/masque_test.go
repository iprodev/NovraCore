// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/carrier"
	"github.com/iprodev/novracore/internal/config"
	"github.com/iprodev/novracore/internal/exit"
	"github.com/iprodev/novracore/internal/masque"
	"github.com/iprodev/novracore/internal/store"
	"github.com/iprodev/novracore/internal/testpeer"
	"github.com/iprodev/novracore/internal/transport"
)

// reassemblingCensor stands before addr as a censor that puts a
// connection's TLS records together again, pieces and all, and stops it if
// they name name: it gets nothing back, ever. Any other is carried.
func reassemblingCensor(t *testing.T, addr, name string) string {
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
			go func() {
				defer c.Close()
				// The records, read until a whole ClientHello is in.
				var seen, hello []byte
				buf := make([]byte, 4096)
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				for {
					n, err := c.Read(buf)
					seen = append(seen, buf[:n]...)
					hello = hello[:0]
					for p := seen; len(p) >= 5 && p[0] == 0x16; {
						size := int(binary.BigEndian.Uint16(p[3:5]))
						if len(p) < 5+size {
							break
						}
						hello = append(hello, p[5:5+size]...)
						p = p[5+size:]
					}
					if len(hello) >= 4 && len(hello) >= 4+(int(hello[1])<<16|int(hello[2])<<8|int(hello[3])) || err != nil {
						break
					}
				}
				c.SetReadDeadline(time.Time{})
				if bytes.Contains(hello, []byte(name)) {
					io.Copy(io.Discard, c)
					return
				}
				up, err := net.Dial("tcp", addr)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(seen)
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	return ln.Addr().String()
}

// quicCensor stands before addr as a censor that judges a UDP flow by its
// first datagram, and drops for good a flow that begins with QUIC's first
// packet (a long header of version 1). Any other flow is carried both ways.
func quicCensor(t *testing.T, addr string) string {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { front.Close() })
	to, _ := net.ResolveUDPAddr("udp", addr)
	var mu sync.Mutex
	flows := map[string]*net.UDPConn{} // nil: stopped
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			mu.Lock()
			up, known := flows[from.String()]
			if !known {
				quic := n > 5 && buf[0]&0xc0 == 0xc0 && binary.BigEndian.Uint32(buf[1:5]) == 1
				if !quic {
					up, err = net.DialUDP("udp", nil, to)
					if err == nil {
						go func(up *net.UDPConn, from *net.UDPAddr) {
							b := make([]byte, 2048)
							for {
								n, err := up.Read(b)
								if err != nil {
									return
								}
								front.WriteToUDP(b[:n], from)
							}
						}(up, from)
					}
				}
				flows[from.String()] = up
			}
			mu.Unlock()
			if up != nil {
				up.Write(buf[:n])
			}
		}
	}()
	return front.LocalAddr().String()
}

// WARP over MASQUE behind censors: one that reads the server name however
// the ClientHello is cut (over HTTP/2), and one that drops flows that begin
// with QUIC (over HTTP/3). The endpoint does not answer as the link has it;
// the engine finds a way that does, connects, and remembers it, so that
// the next time on that network it connects at once. Where nothing
// answers, the chain is given up at once.
func TestMASQUEIsFound(t *testing.T) {
	for _, h2 := range []bool{true, false} {
		name := "over HTTP/3"
		if h2 {
			name = "over HTTP/2"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			der, _ := x509.MarshalPKCS8PrivateKey(key)
			peer := testpeer.StartMASQUE(t, &key.PublicKey)
			stage, endpoint := exit.WarpMASQUEName, quicCensor(t, peer.Endpoint)
			if h2 {
				stage, endpoint = exit.WarpMASQUEH2Name, reassemblingCensor(t, peer.EndpointH2, masque.ServerName)
			}
			options, _ := json.Marshal(map[string]any{
				"private_key": base64.StdEncoding.EncodeToString(der), "endpoint": endpoint,
				"addresses": []string{"10.9.0.2"}, "pins": []string{peer.Pin}, "dns": []string{"10.9.0.1"},
			})
			p := config.Profile{Schema: config.SchemaVersion, ID: "warp", Name: "WARP", Chains: []config.Chain{{
				Exit: config.Stage{Type: stage, Options: options}, Carrier: config.Stage{Type: carrier.DirectName},
			}}}
			reg := transport.NewRegistry()
			for _, spec := range []transport.Spec{carrier.DirectSpec, exit.WarpMASQUESpec, exit.WarpMASQUEH2Spec} {
				if err := reg.Register(spec); err != nil {
					t.Fatal(err)
				}
			}
			st, err := store.Open(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			var logged lockedBuffer
			e := New(Config{
				Registry: reg, Memory: st, Network: func() string { return "net-1" },
				Logger: slog.New(slog.NewTextHandler(&logged, nil)),
			})
			// No other endpoints: the censored one, in other ways.
			e.masqueCandidates = func(bool) []netip.AddrPort { return nil }
			runCtx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() { e.Run(runCtx); close(done) }()
			defer func() { cancel(); <-done }()

			settings := config.DefaultSettings()
			settings.SOCKS5.Listen = "127.0.0.1:0"
			settings.Health.Targets = []string{"10.9.0.1:80"}
			connect := func(p config.Profile) Status {
				t.Helper()
				if err := e.Connect(ctx, p, settings, ConnectOptions{}); err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(40 * time.Second)
				for {
					s := e.Status()
					if s.State == StateConnected || s.State == StateFailed {
						return s
					}
					if time.Now().After(deadline) {
						t.Fatalf("the engine is %s\n%s", s.State, logged.String())
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			began := time.Now()
			if s := connect(p); s.State != StateConnected {
				t.Fatalf("not connected: %s\n%s", s.Error, logged.String())
			}
			t.Logf("connected in %v", time.Since(began).Round(time.Millisecond))
			text := logged.String()
			want := `how="with no server name`
			if !h2 {
				want = `how="with the server name, after`
			}
			if !strings.Contains(text, "looking for a way that does") || !strings.Contains(text, want) {
				t.Errorf("the log does not say %q:\n%s", want, text)
			}
			found := st.RecallFound("warp", "net-1", "mq "+p.Chains[0].Digest())
			if len(found) != 1 || !strings.Contains(found[0], endpoint) {
				t.Errorf("remembered %q", found)
			}
			if err := e.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}

			// The next time, at once, with no search.
			began = time.Now()
			if s := connect(p); s.State != StateConnected {
				t.Fatalf("not connected the second time: %s", s.Error)
			}
			if took := time.Since(began); took > 5*time.Second {
				t.Errorf("connecting again took %v", took)
			}
			if n := strings.Count(logged.String(), "looking for a way that does"); n != 1 {
				t.Errorf("searched %d times", n)
			}
			if err := e.Disconnect(ctx); err != nil {
				t.Fatal(err)
			}

			// An endpoint where nothing answers: given up at once.
			silent, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer silent.Close()
			nothing := silent.LocalAddr().String()
			if h2 {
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
						go io.Copy(io.Discard, c)
					}
				}()
				nothing = ln.Addr().String()
			}
			var o map[string]any
			json.Unmarshal(options, &o)
			o["endpoint"] = nothing
			other := p
			other.ID = "warp-2"
			other.Chains = append([]config.Chain(nil), p.Chains...)
			other.Chains[0].Exit.Options, _ = json.Marshal(o)
			e.masqueSearchTimeout = 6 * time.Second
			s := connect(other)
			if s.State != StateFailed || !strings.Contains(s.Error, "no WARP endpoint answers over MASQUE") {
				t.Errorf("with nothing answering: %s %s", s.State, s.Error)
			}
		})
	}
}
