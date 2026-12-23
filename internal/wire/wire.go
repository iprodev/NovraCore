// SPDX-License-Identifier: AGPL-3.0-or-later

// Package wire counts the packets of the connections a way to a server is
// made of: some networks let the first few of each connection through and
// then stop carrying it, and only how many came and went tells where. What
// dials a way puts a Meter in the context; the sockets opened with it are
// noted as they are made. TCP's packets are the system's own count, where it
// tells it (Linux and Android, macOS); datagrams are counted as they pass.
package wire

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
)

// Count is what went to the far end (up) and what came (down): packets, and
// the bytes in them, what is below TCP and UDP left out.
type Count struct {
	PacketsUp, PacketsDown int
	BytesUp, BytesDown     uint64
}

func (c Count) and(d Count) Count {
	return Count{c.PacketsUp + d.PacketsUp, c.PacketsDown + d.PacketsDown, c.BytesUp + d.BytesUp, c.BytesDown + d.BytesDown}
}

// Meter counts the packets of the connections noted in it.
type Meter struct {
	// datagrams, and their bytes
	up, down, upBytes, downBytes atomic.Int64
	datagram                     atomic.Bool

	mu  sync.Mutex
	tcp []syscall.RawConn
}

type key struct{}

// With is ctx carrying m.
func With(ctx context.Context, m *Meter) context.Context { return context.WithValue(ctx, key{}, m) }

// Of is the Meter ctx carries, nil for none.
func Of(ctx context.Context) *Meter {
	m, _ := ctx.Value(key{}).(*Meter)
	return m
}

// TCP notes a TCP connection in the Meter ctx carries.
func TCP(ctx context.Context, conn net.Conn) {
	m := Of(ctx)
	if m == nil {
		return
	}
	if sc, ok := conn.(syscall.Conn); ok {
		if raw, err := sc.SyscallConn(); err == nil {
			m.mu.Lock()
			m.tcp = append(m.tcp, raw)
			m.mu.Unlock()
		}
	}
}

// Datagrams is pc, whose packets count in the Meter ctx carries; pc itself
// where it carries none.
func Datagrams(ctx context.Context, pc net.PacketConn) net.PacketConn {
	m := Of(ctx)
	if m == nil {
		return pc
	}
	m.datagram.Store(true)
	return &counted{PacketConn: pc, m: m}
}

type counted struct {
	net.PacketConn
	m *Meter
}

func (c *counted) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if err == nil {
		c.m.up.Add(1)
		c.m.upBytes.Add(int64(n))
	}
	return n, err
}

func (c *counted) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.m.down.Add(1)
		c.m.downBytes.Add(int64(n))
	}
	return n, addr, err
}

// SetReadBuffer and SetWriteBuffer are what QUIC asks of a socket.
func (c *counted) SetReadBuffer(n int) error {
	if b, ok := c.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return b.SetReadBuffer(n)
	}
	return nil
}

func (c *counted) SetWriteBuffer(n int) error {
	if b, ok := c.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return b.SetWriteBuffer(n)
	}
	return nil
}

// Count is what the connections noted, and still open, have sent and had: ok
// false where that cannot be told.
func (m *Meter) Count() (c Count, ok bool) {
	if m == nil {
		return Count{}, false
	}
	if ok = m.datagram.Load(); ok {
		c = Count{int(m.up.Load()), int(m.down.Load()), uint64(m.upBytes.Load()), uint64(m.downBytes.Load())}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, raw := range m.tcp {
		if one, has := connection(raw); has {
			c, ok = c.and(one), true
		}
	}
	return c, ok
}
