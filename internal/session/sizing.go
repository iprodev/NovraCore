// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
	"github.com/iprodev/novracore/internal/udpway"
)

// sizing is the congestion control of a client's connection over QUIC, which it leaves as it is, and has
// its packets be as large as the network lets them through (udpway.Sizes).
type sizing struct {
	quic.CongestionController
	sizes *udpway.Sizes
	conn  atomic.Pointer[quic.Conn]

	// It is told of packets by the connection, and asked what it found by a log.
	mu    sync.Mutex
	sizer *udpway.Sizer
}

// sizing has cfg be for a connection that begins as b says, and returns what finds out how large its
// packets are to be; nil where nothing is learned of that.
func (s *QUIC) sizing(cfg *quic.Config, b beginning) *sizing {
	if s.sizes == nil {
		return nil
	}
	sizes := s.sizes()
	if sizes == nil {
		return nil
	}
	size, first := sizes.Size(), udpway.PacketMost
	if cfg.MinInitialPacketSize > 0 {
		first = sizes.First(b.beside)
	}
	cfg.InitialPacketSize = uint16(first)
	z, control := &sizing{sizes: sizes}, cfg.NewCongestionController
	z.sizer = sizes.For(size, first, z.set)
	cfg.NewCongestionController = func() quic.CongestionController {
		z.CongestionController = control()
		return z
	}
	return z
}

// on is that conn is made.
func (z *sizing) on(conn *quic.Conn) {
	if z == nil {
		return
	}
	z.conn.Store(conn)
	z.mu.Lock()
	defer z.mu.Unlock()
	z.sizer.Made()
}

func (z *sizing) set(size int) {
	if c := z.conn.Load(); c != nil {
		c.SetPacketSize(size)
	}
}

// takes notes what the server said of first packets.
func (z *sizing) takes(small bool) {
	if z != nil {
		z.sizes.Takes(small)
	}
}

func (z *sizing) said() []any {
	if z == nil {
		return nil
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.sizer.Said()
}

func (z *sizing) Sent(now time.Duration, size, inFlight int) quic.PacketMark {
	z.mu.Lock()
	z.sizer.Sent(size)
	z.mu.Unlock()
	return z.CongestionController.Sent(now, size, inFlight)
}

func (z *sizing) Acked(m quic.PacketMark, size int) {
	z.fared(size, false)
	z.CongestionController.Acked(m, size)
}

func (z *sizing) Lost(m quic.PacketMark, size int) {
	z.fared(size, true)
	z.CongestionController.Lost(m, size)
}

func (z *sizing) fared(size int, lost bool) {
	z.mu.Lock()
	z.sizer.Fared(size, lost)
	z.mu.Unlock()
}

func (z *sizing) Told(now, rtt time.Duration, inFlight int) {
	z.CongestionController.Told(now, rtt, inFlight)
	z.mu.Lock()
	z.sizer.Told(rtt)
	z.mu.Unlock()
}
