// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

const (
	// MaxDatagram is the largest datagram carried: the most UDP holds.
	MaxDatagram = 65507
	// packetIdleTimeout ends an exchange of datagrams nothing went through
	// for this long; UDP has no other way to say it is over.
	packetIdleTimeout = 2 * time.Minute
)

// ErrDatagramTooLarge is returned for datagrams over MaxDatagram.
var ErrDatagramTooLarge = errors.New("relay: datagram too large")

// errCutShort is what reading a datagram returns when the stream stopped in the
// middle of it: what comes after it could not be told apart any more.
var errCutShort = errors.New("relay: a datagram was cut short")

// writeDatagram writes p with its two-byte length in front, in one write.
func writeDatagram(w io.Writer, p []byte) error {
	if len(p) > MaxDatagram {
		return ErrDatagramTooLarge
	}
	frame := make([]byte, 2, 2+len(p))
	binary.BigEndian.PutUint16(frame, uint16(len(p)))
	_, err := w.Write(append(frame, p...))
	return err
}

// readDatagram reads the next datagram into p and returns its length. Like
// a UDP socket, it cuts a datagram that does not fit short.
func readDatagram(r io.Reader, p []byte) (int, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return 0, err
	}
	return readData(r, p, int(binary.BigEndian.Uint16(size[:])))
}

// readData reads the n bytes of a datagram whose length has been read.
func readData(r io.Reader, p []byte, n int) (int, error) {
	if _, err := io.ReadFull(r, p[:min(n, len(p))]); err != nil {
		return 0, err
	}
	if n > len(p) {
		if _, err := io.CopyN(io.Discard, r, int64(n-len(p))); err != nil {
			return 0, err
		}
		n = len(p)
	}
	return n, nil
}

// datagrams reads a stream's datagrams, and goes on where a deadline cut one off.
type datagrams struct {
	r io.Reader
	// head is what was read of the next one's length, and part of it itself.
	head  [2]byte
	heads int
	part  []byte
}

// next returns the next datagram, for the caller to keep.
func (d *datagrams) next() ([]byte, error) {
	for d.heads < len(d.head) {
		n, err := d.r.Read(d.head[d.heads:])
		d.heads += n
		if err != nil && d.heads < len(d.head) {
			return nil, err
		}
	}
	size := int(binary.BigEndian.Uint16(d.head[:]))
	if d.part == nil {
		d.part = make([]byte, 0, size)
	}
	for len(d.part) < size {
		n, err := d.r.Read(d.part[len(d.part):size])
		d.part = d.part[:len(d.part)+n]
		if err != nil && len(d.part) < size {
			return nil, err
		}
	}
	p := d.part
	d.heads, d.part = 0, nil
	return p, nil
}

// read reads the next datagram into p, as readDatagram does.
func (d *datagrams) read(p []byte) (int, error) {
	if d.heads == 0 {
		return readDatagram(d.r, p)
	}
	next, err := d.next()
	return copy(p, next), err
}

// packetConn is the client's end of a stream after Packet: a datagram
// socket connected to the destination that was asked for.
type packetConn struct {
	stream net.Conn

	readMu sync.Mutex
	head   [2]byte // the length of the next datagram
	headN  int     // bytes of head read so far

	writeMu sync.Mutex
}

// NewPacketConn returns stream, on which Packet has succeeded, as a
// datagram socket. The address given to WriteTo is ignored, because the
// far end is connected to one destination, and ReadFrom reports
// transport.PeerAddr.
func NewPacketConn(stream net.Conn) net.PacketConn {
	return &packetConn{stream: stream}
}

// WaitDatagram implements transport.DatagramWaiter: a datagram has come when its
// length has, which goes with it.
func (c *packetConn) WaitDatagram() error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.readHead()
}

func (c *packetConn) readHead() error {
	for c.headN < len(c.head) {
		n, err := c.stream.Read(c.head[c.headN:])
		if c.headN += n; err != nil && c.headN < len(c.head) {
			return err
		}
	}
	return nil
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if err := c.readHead(); err != nil {
		return 0, transport.PeerAddr{}, err
	}
	n, err := readData(c.stream, p, int(binary.BigEndian.Uint16(c.head[:])))
	if err != nil {
		// Not the error itself, by which a deadline that passed would
		// look like nothing having come.
		return 0, transport.PeerAddr{}, fmt.Errorf("%w (%v)", errCutShort, err)
	}
	c.headN = 0
	return n, transport.PeerAddr{}, nil
}

func (c *packetConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := writeDatagram(c.stream, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) Close() error                       { return c.stream.Close() }
func (c *packetConn) LocalAddr() net.Addr                { return transport.PeerAddr{} }
func (c *packetConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *packetConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *packetConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }

// relayPackets carries datagrams between the stream and the UDP socket
// until either fails, ctx is cancelled, or nothing has passed for
// packetIdleTimeout. It closes both. from reads those of the stream. look, if
// not nil, is shown the first datagrams that go out (Guard.First).
func relayPackets(ctx context.Context, stream net.Conn, from *datagrams, conn net.Conn, look func(p []byte) (more bool, err error)) {
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		stream.Close()
	})
	defer stop()

	// From the client to the destination. Every datagram pushes the idle
	// deadline of the other direction out.
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		buf := make([]byte, MaxDatagram)
		for {
			n, err := from.read(buf)
			if err != nil {
				return
			}
			if look != nil {
				more, err := look(buf[:n])
				if err != nil {
					return
				}
				if !more {
					look = nil
				}
			}
			conn.SetReadDeadline(time.Now().Add(packetIdleTimeout))
			conn.Write(buf[:n]) // an unreachable destination is no reason to stop
		}
	}()

	// From the destination to the client.
	buf := make([]byte, MaxDatagram)
	conn.SetReadDeadline(time.Now().Add(packetIdleTimeout))
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				continue // nothing listening there right now; that may change
			}
			if errors.Is(err, syscall.EMSGSIZE) {
				continue // a router on the way had no room for one that went out
			}
			break
		}
		if err := writeDatagram(stream, buf[:n]); err != nil {
			break
		}
	}
	conn.Close()
	stream.Close()
	<-done
}
