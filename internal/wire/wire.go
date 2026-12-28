// SPDX-License-Identifier: AGPL-3.0-or-later

// Package wire counts the packets of the connections a way to a server is
// made of: some networks let the first few of each connection through and
// then stop carrying it, and only how many came and went tells where. What
// dials a way puts a Meter in the context; the sockets opened with it are
// noted as they are made. TCP's packets are the system's own count, where it
// tells it (Linux and Android, macOS); datagrams are counted as they pass.
//
// The Meter closes them too (Cut), where what runs over them cannot be closed
// without waiting for a write that takes no more.
package wire

import (
	"context"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
)

// Count is what went to the far end (up) and what came (down): packets, and
// the bytes in them, what is below TCP and UDP left out.
type Count struct {
	PacketsUp, PacketsDown int
	BytesUp, BytesDown     uint64
	// Passed is how many of the packets, both ways together, are known to have got
	// through: not what was sent and not acknowledged, nor what was sent again. Of a
	// connection that the network stopped it is after how many.
	Passed int
	// Ports is how a way that can go on over another of its server's ports
	// did so; nil for one that never did, and of which nothing else is known.
	Ports *Ports
}

func (c Count) and(d Count) Count {
	c.PacketsUp, c.PacketsDown = c.PacketsUp+d.PacketsUp, c.PacketsDown+d.PacketsDown
	c.BytesUp, c.BytesDown = c.BytesUp+d.BytesUp, c.BytesDown+d.BytesDown
	c.Passed += d.Passed
	return c
}

// Ports is how often a way went on over another of its server's ports, how
// many of those it left the network had stopped, and after how many packets,
// both ways together, each of the last stopsKept of these; and whether it
// helped that ports begin as a call does once one was stopped: 1, it did; -1,
// it did not; 0, not known, or not tried.
type Ports struct {
	Moves, Stops int
	After        []int
	Calls        int
}

// stopsKept is how many of the ports stopped a Meter keeps the packets of.
const stopsKept = 16

// Meter counts the packets of the connections noted in it.
type Meter struct {
	// datagrams, and their bytes; passedUp is what up was when one last came
	up, down, upBytes, downBytes atomic.Int64
	passedUp                     atomic.Int64
	datagram                     atomic.Bool

	mu    sync.Mutex
	tcp   []syscall.RawConn
	ports Ports
	// open are the sockets noted; cut, that they were closed, and that each
	// noted from then on is.
	open []io.Closer
	cut  bool
	// begun is how many connections over TCP were begun (Begins).
	begun atomic.Int64
	// parts are the Meters of what is counted here too (Adopt), and past what those
	// counted that are no more, with pastTaken of Taken.
	parts     map[*Meter]struct{}
	past      Count
	pastTaken uint64
}

// Adopt has m count what part does too, until Leave: many connections are one way's.
func (m *Meter) Adopt(part *Meter) {
	m.mu.Lock()
	if m.parts == nil {
		m.parts = map[*Meter]struct{}{}
	}
	m.parts[part] = struct{}{}
	cut := m.cut
	m.mu.Unlock()
	if cut {
		part.Cut()
	}
}

// Leave has m keep what part counted so far, and count no more of it: its connections are
// about to be closed.
func (m *Meter) Leave(part *Meter) {
	c, _ := part.Count()
	taken := part.Taken()
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.parts[part]; ok {
		delete(m.parts, part)
		m.past, m.pastTaken = m.past.and(c), m.pastTaken+taken
	}
}

// socket notes one of the way's sockets, to be closed by Cut.
func (m *Meter) socket(c io.Closer) {
	m.mu.Lock()
	cut := m.cut
	if !cut {
		m.open = append(m.open, c)
	}
	m.mu.Unlock()
	if cut {
		c.Close()
	}
}

// Abort is Cut, each connection over TCP ended with one packet: what is on its way on it is
// not waited for, and nothing more is said.
func (m *Meter) Abort() {
	if m == nil {
		return
	}
	m.mu.Lock()
	open, parts := slices.Clone(m.open), slices.Collect(maps.Keys(m.parts))
	m.mu.Unlock()
	for _, c := range open {
		if tcp, ok := c.(interface{ SetLinger(sec int) error }); ok {
			tcp.SetLinger(0)
		}
	}
	for _, p := range parts {
		p.Abort()
	}
	m.Cut()
}

// Cut closes every socket noted in m, and each noted from then on: what waits
// for one, a write it takes no more of among them, ends at once.
func (m *Meter) Cut() {
	if m == nil {
		return
	}
	m.mu.Lock()
	open, parts := m.open, slices.Collect(maps.Keys(m.parts))
	m.open, m.cut = nil, true
	m.mu.Unlock()
	for _, c := range open {
		c.Close()
	}
	for _, p := range parts {
		p.Cut()
	}
}

// Moved notes that the way goes on over another of its server's ports.
func (m *Meter) Moved() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ports.Moves++
}

// Stopped notes that the network had stopped a port after so many packets.
func (m *Meter) Stopped(packets int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ports.Stops++
	m.ports.After = append(m.ports.After, packets)
	if over := len(m.ports.After) - stopsKept; over > 0 {
		m.ports.After = m.ports.After[over:]
	}
}

// Called notes whether it helps that ports begin as a call does, one that did
// not having been stopped.
func (m *Meter) Called(helps bool) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ports.Calls = -1; helps {
		m.ports.Calls = 1
	}
}

type key struct{}

// With is ctx carrying m.
func With(ctx context.Context, m *Meter) context.Context { return context.WithValue(ctx, key{}, m) }

// Of is the Meter ctx carries, nil for none.
func Of(ctx context.Context) *Meter {
	m, _ := ctx.Value(key{}).(*Meter)
	return m
}

// Begins notes in the Meter ctx carries that a connection over TCP is begun, whatever
// becomes of it.
func Begins(ctx context.Context) {
	if m := Of(ctx); m != nil {
		m.begun.Add(1)
	}
}

// Begun is how many connections over TCP were begun for m.
func (m *Meter) Begun() int {
	if m == nil {
		return 0
	}
	return int(m.begun.Load())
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
	m.socket(conn)
}

// EachTCP has f be called with each of the connections over TCP noted in m.
func (m *Meter) EachTCP(f func(syscall.RawConn)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	tcp := slices.Clone(m.tcp)
	m.mu.Unlock()
	for _, raw := range tcp {
		f(raw)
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
	m.socket(pc)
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
		c.m.passedUp.Store(c.m.up.Load())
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

// packetTakes is how many bytes a packet from the far end stands for where the
// system does not tell what it says: about what one that acknowledges does.
const packetTakes = 500

// Taken is about how many bytes the far end took of what it was sent on the
// connections noted, and sent itself: only how much it grows by tells. It does
// not grow where the far end takes nothing more, or the network brings nothing;
// and stays 0 where the system tells nothing.
func (m *Meter) Taken() uint64 {
	if m == nil {
		return 0
	}
	n := uint64(m.down.Load()) * packetTakes
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, raw := range m.tcp {
		n += taken(raw)
	}
	for p := range m.parts {
		n += p.Taken()
	}
	return n + m.pastTaken
}

// Owes reports whether the far end has not yet taken something that went on the
// connections over TCP noted; false where the system does not tell.
func (m *Meter) Owes() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.tcp, owes)
}

// Count is what the connections noted, and still open, have sent and had: ok
// false where that cannot be told.
func (m *Meter) Count() (c Count, ok bool) {
	if m == nil {
		return Count{}, false
	}
	if ok = m.datagram.Load(); ok {
		c = Count{PacketsUp: int(m.up.Load()), PacketsDown: int(m.down.Load()), BytesUp: uint64(m.upBytes.Load()), BytesDown: uint64(m.downBytes.Load())}
		c.Passed = int(m.passedUp.Load()) + c.PacketsDown
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ports.Moves > 0 || m.ports.Calls != 0 {
		c.Ports = &Ports{m.ports.Moves, m.ports.Stops, slices.Clone(m.ports.After), m.ports.Calls}
	}
	for _, raw := range m.tcp {
		if one, has := connection(raw); has {
			c, ok = c.and(one), true
		}
	}
	for p := range m.parts {
		if one, has := p.Count(); has {
			c, ok = c.and(one), true
		}
	}
	if m.past != (Count{}) {
		c, ok = c.and(m.past), true
	}
	return c, ok
}
