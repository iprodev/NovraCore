// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// redirected is a datagram socket that sends what is written on it to
// another address than the one it is given, as a tunnel would carry it.
type redirected struct {
	net.PacketConn
	to   net.Addr
	mu   *sync.Mutex
	told *[]net.Addr
}

func (r redirected) WriteTo(b []byte, addr net.Addr) (int, error) {
	r.mu.Lock()
	*r.told = append(*r.told, addr)
	r.mu.Unlock()
	return r.PacketConn.WriteTo(b, r.to)
}

// A resolver over UDP asked through a way of the caller's: the query
// written for the resolver's address, sent again when it was lost; and
// over TCP, through the way's streams, where the way carries no datagrams.
func TestUDPThroughAGivenWay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var queries atomic.Int64
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := server.ReadFrom(buf)
			if err != nil {
				return
			}
			if queries.Add(1) == 1 {
				continue // the first is lost on the way
			}
			server.WriteTo(answer(buf[:n], 0), from)
		}
	}()

	// The address the client is told is not one that answers: only the
	// given way leads to the resolver.
	nowhere := netip.MustParseAddrPort("192.0.2.1:53")
	var mu sync.Mutex
	var asked []netip.AddrPort
	var told []net.Addr
	client := NewClient(Endpoint{Scheme: SchemeUDP, Addr: nowhere}, Options{
		DialPacket: func(ctx context.Context, addr netip.AddrPort) (net.PacketConn, error) {
			mu.Lock()
			asked = append(asked, addr)
			mu.Unlock()
			conn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				return nil, err
			}
			return redirected{PacketConn: conn, to: server.LocalAddr(), mu: &mu, told: &told}, nil
		},
		Dial: func(context.Context, netip.AddrPort) (net.Conn, error) {
			t.Error("a stream was opened to a resolver the way carries datagrams to")
			return nil, errors.New("no streams")
		},
	})
	defer client.Close()
	start := time.Now()
	resp, _, err := client.Exchange(ctx, namedQuery("a.example.", 7))
	if err != nil {
		t.Fatal(err)
	}
	if id := binary.BigEndian.Uint16(resp); id != 7 {
		t.Errorf("the answer has ID %d", id)
	}
	if took := time.Since(start); took < udpResend {
		t.Errorf("answered in %s, before the query was sent again", took)
	}
	mu.Lock()
	if len(asked) != 1 || asked[0] != nowhere {
		t.Errorf("the way was asked for %v", asked)
	}
	for _, addr := range told {
		if addr.String() != nowhere.String() {
			t.Errorf("a packet was written for %v", addr)
		}
	}
	mu.Unlock()
	if n := queries.Load(); n != 2 {
		t.Errorf("the resolver had %d queries", n)
	}

	// A way without datagrams.
	plain := newStreamResolver(t, nil, 0)
	fallback := NewClient(Endpoint{Scheme: SchemeUDP, Addr: nowhere}, Options{
		DialPacket: func(context.Context, netip.AddrPort) (net.PacketConn, error) {
			return nil, fmt.Errorf("%w: the way carries no datagrams", errors.ErrUnsupported)
		},
		Dial: func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			if addr != nowhere {
				t.Errorf("a stream was asked for to %v", addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", plain.endpoint(SchemeTCP, "").Addr.String())
		},
	})
	defer fallback.Close()
	exchangeMany(t, fallback, 3)
	if plain.queries.Load() == 0 {
		t.Error("the resolver was not asked over TCP")
	}

	// Any other failure of the way is the exchange's.
	broken := NewClient(Endpoint{Scheme: SchemeUDP, Addr: nowhere}, Options{
		DialPacket: func(context.Context, netip.AddrPort) (net.PacketConn, error) {
			return nil, errors.New("not connected")
		},
		Dial: func(context.Context, netip.AddrPort) (net.Conn, error) {
			t.Error("a stream was opened when the way failed")
			return nil, errors.New("no streams")
		},
	})
	defer broken.Close()
	if _, _, err := broken.Exchange(ctx, namedQuery("a.example.", 8)); err == nil || err.Error() != "not connected" {
		t.Errorf("through a broken way: %v", err)
	}
}
