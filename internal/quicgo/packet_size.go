package quic

import "github.com/iprodev/novracore/internal/quicgo/internal/protocol"

// (This file is Novra's.)

// SetMaxPacketSize has no packet of more than size bytes be sent from now on, though the path takes
// larger ones; 0 takes that back. A connection that is made is meant, where packets need not have 1200.
// A congestion control from outside may call it, too, as it is told of a packet: it is for the next.
func (c *Conn) SetMaxPacketSize(size int) { c.mostPacketSize.Store(uint32(size)) }

// minInitialPacketSize is how many bytes an Initial packet is to have at the least.
func (c *Config) minInitialPacketSize() protocol.ByteCount {
	if c.MinInitialPacketSize == 0 {
		return protocol.MinInitialPacketSize
	}
	return protocol.ByteCount(c.MinInitialPacketSize)
}
