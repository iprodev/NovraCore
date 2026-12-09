// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import "net"

// connected is a net.PacketConn over a connection that already has one
// peer.
type connected struct {
	net.Conn
}

// ConnectedPacketConn returns conn, which exchanges datagrams with one
// fixed peer, as a net.PacketConn: the address given to WriteTo is ignored
// and ReadFrom reports PeerAddr.
func ConnectedPacketConn(conn net.Conn) net.PacketConn {
	return connected{conn}
}

func (c connected) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := c.Conn.Read(p)
	return n, PeerAddr{}, err
}

func (c connected) WriteTo(p []byte, _ net.Addr) (int, error) {
	return c.Conn.Write(p)
}
