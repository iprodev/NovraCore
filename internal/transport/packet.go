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

// WaitDatagram implements DatagramWaiter, where the peer is reached over a
// socket of the system's that lets it be seen.
func (c connected) WaitDatagram() error {
	socket, ok := c.Conn.(*net.UDPConn)
	if !ok || !canWaitReadable {
		return nil
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	return waitReadable(raw)
}

// A DatagramWaiter is a datagram socket that can tell that a datagram has come
// before it is given a buffer for it, so that a socket nothing comes on needs
// none.
type DatagramWaiter interface {
	// WaitDatagram waits until ReadFrom has a datagram to give, or returns
	// why it never will. The deadline for reading holds for it.
	WaitDatagram() error
}

// WaitDatagram waits for a datagram on conn, if conn can tell that one has come;
// if not, it returns at once, and ReadFrom waits.
func WaitDatagram(conn net.PacketConn) error {
	if w, ok := conn.(DatagramWaiter); ok {
		return w.WaitDatagram()
	}
	return nil
}
