// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/chain"
	"github.com/iprodev/novracore/internal/transport"
)

// errNotConnected is what dialling gets while there is no chain.
var errNotConnected = &transport.DialError{Code: transport.DialNetworkUnreachable, Err: errors.New("not connected")}

// suspicionThreshold is how many dials in a row may fail in a way that
// says nothing of their destination before the tunnel itself is checked.
const suspicionThreshold = 3

// outbound is where the engine's ingress dials: the chain that is active,
// whichever that is at the moment. Ingress is set up once and outlives the
// chains, so a chain that is replaced takes no listener down with it.
//
// It also keeps count, and keeps watch: every dial through the tunnel says
// something about the tunnel, and the monitor only has to ask when the
// dials have said nothing for a while, or nothing good.
type outbound struct {
	mu      sync.RWMutex
	chain   *chain.Chain
	streams transport.StreamDialer
	packets transport.PacketDialer

	// lastGood is when the tunnel last carried an answer from the far
	// end, in nanoseconds since the epoch.
	lastGood atomic.Int64
	// doubts counts dials in a row that failed in a way the tunnel may
	// be to blame for. suspect is told when there are enough.
	doubts  atomic.Int32
	suspect chan struct{}
	// sets counts the chains set, so that what is measured through one
	// can tell that it was replaced meanwhile.
	sets atomic.Uint64
	// dns is that the chain set rides on DNS.
	dns atomic.Bool
	// asks are what was asked through the tunnel and waits (asks.go).
	asks asks
	// six is what is known of the far end's IPv6 (six.go).
	six farIPv6
	// takenNow is how many of the session's bytes the far end had, as the
	// chain set last said, and takenBefore, how many of those before it, in all
	// (moved).
	takenMu               sync.Mutex
	takenNow, takenBefore uint64

	counters
}

// counters are the numbers a status reports.
type counters struct {
	opened, failed atomic.Uint64 // streams
	sent, received atomic.Uint64 // bytes, of streams and datagrams
}

func newOutbound() *outbound {
	return &outbound{suspect: make(chan struct{}, 1)}
}

// set makes ch the chain that is dialled through; nil for none. It returns
// the chain that was.
func (o *outbound) set(ch *chain.Chain) *chain.Chain {
	defer func() { o.asks.reset(time.Now(), o.moved()) }()
	o.mu.Lock()
	defer o.mu.Unlock()
	old := o.chain
	o.chain, o.streams, o.packets = ch, nil, nil
	o.sets.Add(1)
	if ch == nil {
		o.dns.Store(false)
	}
	if ch != nil {
		o.streams, _ = ch.Dialer()
		o.packets, _ = ch.PacketDialer()
		o.lastGood.Store(time.Now().UnixNano())
	}
	o.doubts.Store(0)
	return old
}

// inUse is the chain set, nil for none.
func (o *outbound) inUse() *chain.Chain {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.chain
}

// moved is how many bytes came through the tunnel, and how many of what went
// into it the far end is known to have: while either grows it carries, and what
// is asked through it waits behind something, if it does. It never gets less.
func (o *outbound) moved() uint64 {
	n := uint64(0)
	if ch := o.inUse(); ch != nil {
		for _, st := range ch.Stages() {
			if t, ok := st.(transport.Taker); ok {
				n = t.Taken()
			}
		}
	}
	o.takenMu.Lock()
	defer o.takenMu.Unlock()
	if n < o.takenNow {
		o.takenBefore += o.takenNow
	}
	o.takenNow = n
	return o.received.Load() + o.takenBefore + n
}

// ridesOnDNS says whether the chain set rides on DNS.
func (o *outbound) ridesOnDNS(dns bool) { o.dns.Store(dns) }

// overDNS reports whether the chain dialled through rides on DNS.
func (o *outbound) overDNS() bool { return o.dns.Load() }

// reset starts the counters again, for another profile perhaps.
func (o *outbound) reset() {
	o.six.reset()
	o.opened.Store(0)
	o.failed.Store(0)
	o.sent.Store(0)
	o.received.Store(0)
}

func (o *outbound) current() (transport.StreamDialer, transport.PacketDialer) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.streams, o.packets
}

// good notes that the far end answered through the tunnel.
func (o *outbound) good() {
	o.lastGood.Store(time.Now().UnixNano())
	o.doubts.Store(0)
}

// since returns how long ago the far end last answered.
func (o *outbound) since() time.Duration {
	return time.Since(time.Unix(0, o.lastGood.Load()))
}

// judge takes what a dial through the tunnel ended with for what it says
// about the tunnel.
func (o *outbound) judge(ctx context.Context, err error) {
	switch transport.CodeOf(err) {
	case transport.DialOK, transport.DialConnectionRefused:
		// A refusal came from the far end too.
		o.good()
	case transport.DialTimeout, transport.DialGeneralFailure, transport.DialNetworkUnreachable:
		if errors.Is(ctx.Err(), context.Canceled) {
			// The caller went away; that says nothing.
			return
		}
		if o.doubts.Add(1) >= suspicionThreshold {
			select {
			case o.suspect <- struct{}{}:
			default:
			}
		}
	}
}

// DialStream opens a stream through the active chain, for an application.
func (o *outbound) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	if !o.carriesStreams() {
		return o.dialStream(ctx, dst)
	}
	ended := o.ask()
	conn, err := o.dialStream(ctx, dst)
	ended(err)
	return conn, err
}

// dialStream is DialStream, not counted among what applications ask.
func (o *outbound) dialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	streams, _ := o.current()
	if streams == nil {
		o.failed.Add(1)
		return nil, errNotConnected
	}
	conn, err := streams.DialStream(ctx, dst)
	o.judge(ctx, err)
	if err != nil {
		o.failed.Add(1)
		return nil, err
	}
	o.opened.Add(1)
	counted := &countedConn{Conn: conn, c: &o.counters}
	if half, ok := conn.(halfCloser); ok {
		return &countedHalfConn{countedConn: counted, half: half}, nil
	}
	return counted, nil
}

// carriesStreams reports whether a chain is up.
func (o *outbound) carriesStreams() bool {
	streams, _ := o.current()
	return streams != nil
}

// carriesDatagrams reports whether the active chain carries datagrams.
func (o *outbound) carriesDatagrams() bool {
	_, packets := o.current()
	return packets != nil
}

// DialPacket opens a datagram socket through the active chain, if it
// carries datagrams.
func (o *outbound) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	streams, packets := o.current()
	switch {
	case streams == nil:
		return nil, errNotConnected
	case packets == nil:
		return nil, &transport.DialError{Code: transport.DialCommandNotSupported, Err: errors.New("the connection carries no datagrams")}
	}
	conn, err := packets.DialPacket(ctx, dst)
	if err != nil {
		return nil, err
	}
	return &countedPacketConn{PacketConn: conn, c: &o.counters}, nil
}

// countedConn counts the bytes of a stream.
type countedConn struct {
	net.Conn
	c *counters
}

// NetConn is the stream below (transport.Backed).
func (c *countedConn) NetConn() net.Conn { return c.Conn }

func (c *countedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.c.received.Add(uint64(n))
	return n, err
}

func (c *countedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.c.sent.Add(uint64(n))
	return n, err
}

// WriteTo has the stream below write itself out where it can, as it then holds
// a buffer only while there is something in it, and counts what goes.
func (c *countedConn) WriteTo(w io.Writer) (int64, error) {
	if from, ok := c.Conn.(io.WriterTo); ok {
		return from.WriteTo(&receivedWriter{w, c.c})
	}
	return io.Copy(w, struct{ io.Reader }{c})
}

// receivedWriter counts what is written to it as received.
type receivedWriter struct {
	io.Writer
	c *counters
}

func (w *receivedWriter) Write(p []byte) (int, error) {
	w.c.received.Add(uint64(len(p)))
	return w.Writer.Write(p)
}

// halfCloser is a stream of which one direction can be ended.
type halfCloser interface{ CloseWrite() error }

// countedHalfConn is a countedConn over a stream that can be half closed.
// It is a type of its own because whether a stream can is told by whether
// it has the method.
type countedHalfConn struct {
	*countedConn
	half halfCloser
}

func (c *countedHalfConn) CloseWrite() error { return c.half.CloseWrite() }

// countedPacketConn counts the bytes of a datagram socket.
type countedPacketConn struct {
	net.PacketConn
	c *counters
}

// WaitDatagram implements transport.DatagramWaiter.
func (c *countedPacketConn) WaitDatagram() error { return transport.WaitDatagram(c.PacketConn) }

func (c *countedPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	c.c.received.Add(uint64(n))
	return n, addr, err
}

func (c *countedPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	c.c.sent.Add(uint64(n))
	return n, err
}
