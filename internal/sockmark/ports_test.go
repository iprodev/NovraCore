// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"net"
	"net/netip"
	"testing"
)

// Sockets over UDP that are made in turn go out each from another port, none of which another had
// for hundreds of others, though each is closed at once; also where something else has the next.
func TestPortsInTurn(t *testing.T) {
	far, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	to := far.LocalAddr().(*net.UDPAddr).AddrPort()
	ctx := InTurn(context.Background())
	had := map[uint16]bool{}
	for i := range 2000 {
		c, err := DialUDP(ctx, to)
		if err != nil {
			t.Fatal(err)
		}
		port := c.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		if had[port] {
			t.Fatalf("socket %d goes out from %d, as one before did", i, port)
		}
		had[port] = true
		if i%50 != 0 {
			c.Close()
			continue
		}
		// What follows is another's already.
		defer c.Close()
		for next := port + 1; next <= port+portStep; next++ {
			if o, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), next))); err == nil {
				defer o.Close()
			}
		}
	}
	// Without that it is the system that gives it, as it always was.
	c, err := DialUDP(context.Background(), to)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
