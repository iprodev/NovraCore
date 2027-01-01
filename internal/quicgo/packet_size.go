package quic

import "github.com/iprodev/novracore/internal/quicgo/internal/protocol"

// (This file is Novra's.)

// SetPacketSize has packets of size bytes at the most be sent from now on, larger or smaller than the
// first ones were, and whatever the path was found to take; 0 takes that back. It is for a connection that
// is made. A congestion control from outside may call it, too, as it is told of a packet: it goes for the
// next.
func (c *Conn) SetPacketSize(size int) {
	c.packetSize.Store(uint32(min(size, protocol.MaxPacketBufferSize)))
}

// minInitialPacketSize is how many bytes an Initial packet is to have at the least.
func (c *Config) minInitialPacketSize() protocol.ByteCount {
	if c.MinInitialPacketSize == 0 {
		return protocol.MinInitialPacketSize
	}
	return protocol.ByteCount(c.MinInitialPacketSize)
}
