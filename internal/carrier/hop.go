// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"fmt"
	"net"

	"github.com/iprodev/novracore/internal/names"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/iprodev/novracore/internal/udpway"
)

// HopTo is the client's end of a server at one port. Its sockets are connected to
// it, so that the system says at once where nothing listens there, and one is left for
// another only where the network stops it.
func HopTo(ctx context.Context, n *names.Resolver, server transport.Address, c udpway.HopperConfig) (*udpway.Hopper, error) {
	conn, err := sockmark.DialOverUDP(ctx, func(d *net.Dialer) (net.Conn, error) { return n.Dial(ctx, d, "udp", server.String()) })
	if err != nil {
		return nil, err
	}
	first, ok := conn.(*net.UDPConn)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("%T is no UDP socket", conn)
	}
	at := first.RemoteAddr().(*net.UDPAddr).AddrPort()
	later := context.WithoutCancel(ctx) // sockets opened once the way is up
	c.Addr, c.Ports = at.Addr(), []uint16{at.Port()}
	c.Open = func() (*net.UDPConn, error) {
		if conn := first; conn != nil {
			first = nil
			return conn, nil
		}
		return sockmark.DialUDP(later, at)
	}
	return udpway.NewHopper(c)
}
