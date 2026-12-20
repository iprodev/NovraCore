// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/dnswire"
)

// tlsProxy accepts TLS connections and passes their bytes to target, like a
// DNS over TLS front for a TCP resolver.
func tlsProxy(t *testing.T, cert tls.Certificate, target string) Endpoint {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			front, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer front.Close()
				back, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer back.Close()
				go io.Copy(back, front)
				io.Copy(front, back)
			}()
		}
	}()
	return Endpoint{Scheme: SchemeTLS, Addr: ln.Addr().(*net.TCPAddr).AddrPort(), Host: "dns.example"}
}

// TestTunnelOverEveryTransport carries a DNS tunnel, with its polling and
// its held queries, over each kind of resolver.
func TestTunnelOverEveryTransport(t *testing.T) {
	zone, err := dnswire.ParseZone("t.example.com")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := dnswire.NewServer(udp, dnswire.ServerConfig{
		Zone: zone, Profile: dnswire.Native, ResponseDelay: 200 * time.Millisecond, Listener: ln,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	overUDP := Endpoint{Scheme: SchemeUDP, Addr: udp.LocalAddr().(*net.UDPAddr).AddrPort()}
	overTCP := Endpoint{Scheme: SchemeTCP, Addr: ln.Addr().(*net.TCPAddr).AddrPort()}

	cert, roots := testCertificate(t)
	overTLS := tlsProxy(t, cert, ln.Addr().String())

	// A DNS over HTTPS front that asks the server over UDP.
	upstream := NewClient(overUDP, Options{})
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := io.ReadAll(r.Body)
		resp, _, err := upstream.Exchange(r.Context(), query)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", dnsMessageType)
		w.Write(resp)
	}))
	front.EnableHTTP2 = true
	front.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	front.StartTLS()
	t.Cleanup(front.Close)
	overHTTPS := Endpoint{
		Scheme: SchemeHTTPS, Addr: front.Listener.Addr().(*net.TCPAddr).AddrPort(), Host: "dns.example", Path: defaultPath,
	}

	sessions := srv.Sessions()
	for _, e := range []Endpoint{overUDP, overTCP, overTLS, overHTTPS} {
		t.Run(string(e.Scheme), func(t *testing.T) {
			link := newPool([]Endpoint{e}, poolConfig{
				fanout: 1, timeout: defaultQueryTimeout, options: Options{Roots: roots}, rate: 1000, log: discardLogger(),
			})
			client, err := dnswire.NewClientConn(link, dnswire.ClientConfig{Zone: zone, Profile: dnswire.Native})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()

			const n = 40
			go func() {
				for i := 0; i < n; i++ {
					client.WriteTo([]byte(fmt.Sprintf("%s up %02d", e.Scheme, i)), nil)
					time.Sleep(2 * time.Millisecond)
				}
			}()
			var from net.Addr
			seen := map[string]bool{}
			buf := make([]byte, 2048)
			sessions.SetReadDeadline(time.Now().Add(10 * time.Second))
			for len(seen) < n {
				m, a, err := sessions.ReadFrom(buf)
				if err != nil {
					t.Fatalf("server read after %d packets: %v", len(seen), err)
				}
				if !bytes.HasPrefix(buf[:m], []byte(e.Scheme)) {
					continue // a straggler of the transport before
				}
				from = a
				seen[string(buf[:m])] = true
			}

			big := bytes.Repeat([]byte("d"), srv.MaxPacketSize()/3)
			go func() {
				for i := 0; i < n; i++ {
					sessions.WriteTo(append([]byte{byte(i)}, big...), from)
				}
			}()
			got := map[byte]bool{}
			client.SetReadDeadline(time.Now().Add(10 * time.Second))
			for len(got) < n {
				m, _, err := client.ReadFrom(buf)
				if err != nil {
					t.Fatalf("client read after %d packets: %v", len(got), err)
				}
				if m != len(big)+1 {
					t.Fatalf("client read %d bytes, want %d", m, len(big)+1)
				}
				got[buf[0]] = true
			}

			stats := link.Stats()[0]
			if !stats.Alive || stats.Answered == 0 || stats.RTT <= 0 {
				t.Errorf("resolver after the exchange: %+v", stats)
			}
		})
	}
}
