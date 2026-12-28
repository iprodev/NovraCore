// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
)

// Without a mark the functions open sockets as the net package does.
func TestUnmarked(t *testing.T) {
	ctx := context.Background()
	if Get() != 0 {
		t.Fatalf("a mark of %d before any was set", Get())
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := Dialer().DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	socket, err := ListenUDP(ctx, "udp4")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	to := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	from, err := DialUDP(ctx, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), to.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	if _, err := from.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 16)
	if n, _, err := socket.ReadFromUDPAddrPort(buf); err != nil || string(buf[:n]) != "ping" {
		t.Errorf("a datagram between the sockets: %q, %v", buf[:n], err)
	}
}

// Connections that are made in turn go out each from a port that none had before; one that
// something else has is passed over; and others from where the system puts them.
func TestEachFromAPortOfItsOwn(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { // some systems keep but a few hundred that nobody takes
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	from := func(ctx context.Context) int {
		t.Helper()
		conn, err := Dial(ctx, func(d *net.Dialer) (net.Conn, error) { return d.DialContext(ctx, "tcp", ln.Addr().String()) })
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.(*net.TCPConn).SetLinger(0) // the system may give the port out again at once
		return conn.LocalAddr().(*net.TCPAddr).Port
	}
	ctx := InTurn(context.Background())
	last, had := from(ctx), map[int]bool{}
	for range 200 {
		port := from(ctx)
		if had[port] || port < portsFrom || port >= portsTill {
			t.Fatalf("a connection goes out from %d, which one had before", port)
		}
		if port-last > portStep*(portTries+1) || port < last && port > portsFrom+1000 && port > 50152 {
			t.Errorf("from %d after %d", port, last)
		}
		had[port], last = true, port
	}
	// Those that follow are something else's.
	for port := last + 1; port <= last+2*portStep && port < portsTill; port++ {
		if l, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port))); err == nil {
			defer l.Close()
		}
	}
	if port := from(ctx); port <= last+2*portStep && port > last {
		t.Errorf("from %d, which another has", port)
	}
	if from(context.Background()) == 0 {
		t.Error("from no port")
	}
}
