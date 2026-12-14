// SPDX-License-Identifier: AGPL-3.0-or-later

package turnc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/rtc"
	"github.com/iprodev/novracore/internal/stunmsg"
)

// A relay of the world's (Cloudflare's, say), given by NOVRA_TURN_URLS,
// NOVRA_TURN_USERNAME and NOVRA_TURN_CREDENTIAL: short-lived credentials,
// asked for just before (.github/workflows/turn.yml). Skipped without
// them.
func realRelay(t *testing.T) ([]string, Credentials) {
	urls := os.Getenv("NOVRA_TURN_URLS")
	if urls == "" {
		t.Skip("no relay of the world's given (NOVRA_TURN_URLS)")
	}
	return strings.Split(urls, ","), Credentials{Username: os.Getenv("NOVRA_TURN_USERNAME"), Password: os.Getenv("NOVRA_TURN_CREDENTIAL")}
}

// carrierFor reaches a relay's URL: turn:host:port?transport=udp|tcp, or
// turns: over TLS.
func carrierFor(t *testing.T, ctx context.Context, u string) Carrier {
	t.Helper()
	tlsOn := strings.HasPrefix(u, "turns:")
	rest := strings.TrimPrefix(strings.TrimPrefix(u, "turns:"), "turn:")
	hostport, query, _ := strings.Cut(rest, "?")
	udp := !tlsOn && !strings.Contains(query, "transport=tcp")
	if udp {
		ra, err := net.ResolveUDPAddr("udp4", hostport)
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp4", ":0")
		if err != nil {
			t.Fatal(err)
		}
		return OverUDP(pc, ra)
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp4", hostport)
	if err != nil {
		t.Fatalf("%s: %v", u, err)
	}
	if tlsOn {
		host, _, _ := net.SplitHostPort(hostport)
		tc := tls.Client(c, &tls.Config{ServerName: host})
		if err := tc.HandshakeContext(ctx); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		return OverStream(tc)
	}
	return OverStream(c)
}

// dnsQuery is a question for example.com's address.
func dnsQuery() []byte {
	q := []byte{0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	rand.Read(q[:2])
	for _, l := range []string{"example", "com"} {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

// TestARealRelay allocates on the relay over each of its URLs and asks a
// public resolver through it.
func TestARealRelay(t *testing.T) {
	urls, creds := realRelay(t)
	resolver := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	for _, u := range urls {
		t.Run(u, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			c, err := Dial(ctx, carrierFor(t, ctx, u), creds, resolver)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			t.Logf("relayed from %v", c.Relayed())
			buf := make([]byte, 1500)
			for i := range 6 {
				q := dnsQuery()
				c.WriteTo(q, resolver)
				c.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, _, err := c.ReadFrom(buf)
				if err != nil || n < 12 || !bytes.Equal(buf[:2], q[:2]) {
					t.Fatalf("question %d: %d bytes, %v", i, n, err)
				}
				time.Sleep(100 * time.Millisecond)
			}
			if !c.bound.Load() {
				t.Error("the channel was not bound")
			}
		})
	}
}

// mappedOf is where the world sees pc: its STUN binding at server.
func mappedOf(t *testing.T, pc net.PacketConn, server string) *net.UDPAddr {
	t.Helper()
	ra, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		t.Fatal(err)
	}
	var id [12]byte
	rand.Read(id[:])
	buf := make([]byte, 1500)
	for range 5 {
		pc.WriteTo(stunmsg.New(stunmsg.BindingRequest, id).B, ra)
		pc.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		m, ok := stunmsg.Parse(buf[:n])
		if !ok || m.ID != id {
			continue
		}
		if a, ok := m.Get(stunmsg.AttrXORMappedAddress); ok {
			if ip, port, ok := stunmsg.ParseXORAddress(a.Value, id); ok {
				pc.SetReadDeadline(time.Time{})
				return &net.UDPAddr{IP: ip, Port: port}
			}
		}
	}
	t.Fatalf("no binding from %s", server)
	return nil
}

// TestAServerThroughARealRelay opens a WebRTC channel through the relay
// (its first URL) to a server on this machine, as a client does through
// Cloudflare's: the server's socket first sends the relay a packet, for
// this machine's NAT to let the relay's answers in.
func TestAServerThroughARealRelay(t *testing.T) {
	urls, creds := realRelay(t)
	srv, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	mapped := mappedOf(t, srv, os.Getenv("NOVRA_STUN"))
	t.Logf("the server is seen at %v", mapped)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := Dial(ctx, carrierFor(t, ctx, urls[0]), creds, mapped)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range 3 {
		srv.WriteTo([]byte("open the way"), c.Relayed())
	}

	cert, err := rtc.NewCertificate(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := rtc.ParseFingerprint(rtc.Fingerprint(cert.Certificate[0]))
	ice := rtc.NewCredentials()
	server := &rtc.Server{Credentials: ice, Certificate: cert, Handle: func(_ context.Context, conn net.Conn) {
		defer conn.Close()
		io.Copy(conn, conn)
	}}
	go server.Serve(ctx, srv)
	st, err := rtc.Dial(ctx, c, mapped, rtc.Peer{Credentials: ice, Fingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	data := make([]byte, 1<<20)
	rand.Read(data)
	start := time.Now()
	go st.Write(data)
	st.SetReadDeadline(time.Now().Add(20 * time.Second))
	got := make([]byte, len(data))
	if _, err := io.ReadFull(st, got); err != nil || !bytes.Equal(got, data) {
		t.Fatalf("1 MiB through the relay: %v", err)
	}
	t.Logf("1 MiB there and back through the relay in %v", time.Since(start))
}
