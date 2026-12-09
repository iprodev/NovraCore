// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"net"
	"net/netip"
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
