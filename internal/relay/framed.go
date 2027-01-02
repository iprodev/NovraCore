// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// The stream of a CmdFramed connection carries frames both ways:
//
//	frame: length(2, big endian) | that many bytes
//
// A frame of length zero says that the side that sent it has finished
// sending, as TCP's FIN does: the other side may go on sending, and is
// heard. The stream is closed once both sides have said so. A stream that
// ends before the side at its far end has said so was broken off: the
// connection behind it failed, or the tunnel did, and what came through
// may be cut short. That is passed on as a failure, not as an end.

// maxFrame is the most a frame carries.
const maxFrame = 1<<16 - 1

// closeLinger bounds how long closing waits to say that this side has
// finished, when the stream does not take it at once.
const closeLinger = 2 * time.Second

var (
	// ErrBrokenOff is what a framed connection's Read returns when its
	// stream ended before the far side said it had finished.
	ErrBrokenOff = errors.New("relay: the connection was broken off")

	errFinished = errors.New("relay: this side has finished sending")
)

// FramedConn is a framed stream as a connection that can be half closed:
// CloseWrite says that this side has finished, Read returns io.EOF once
// the far side has said so, and ErrBrokenOff if the stream ended without
// it. Abort ends the stream without saying so, which the far side passes
// on as a failure.
type FramedConn struct {
	stream net.Conn

	readMu sync.Mutex
	head   [2]byte
	headN  int  // bytes of head read so far
	left   int  // bytes of the current frame not read yet
	ended  bool // the far side has finished

	writeMu  sync.Mutex
	buf      []byte
	finished bool  // this side has said that it has finished
	broken   error // a frame that was cut short: the stream is no more

	closed atomic.Bool // closed or aborted here
}

// NewFramedConn returns stream, on which the request for CmdFramed has
// been answered with success, as the connection it carries.
func NewFramedConn(stream net.Conn) *FramedConn {
	return &FramedConn{stream: stream}
}

// NetConn is the stream that carries the frames (transport.Backed).
func (c *FramedConn) NetConn() net.Conn { return c.stream }

// Read reads the far side's bytes.
func (c *FramedConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for c.left == 0 {
		if c.ended {
			return 0, io.EOF
		}
		n, err := c.stream.Read(c.head[c.headN:])
		c.headN += n
		if c.headN < len(c.head) {
			if err != nil {
				return 0, c.failed(err)
			}
			continue
		}
		c.headN = 0
		if c.left = int(binary.BigEndian.Uint16(c.head[:])); c.left == 0 {
			c.ended = true
			return 0, io.EOF
		}
		// An error that came with the head comes again on the next read.
	}
	n, err := c.stream.Read(p[:min(len(p), c.left)])
	c.left -= n
	if err != nil && n == 0 {
		return 0, c.failed(err)
	}
	return n, nil
}

// WriteTo copies the far side's bytes to w until it finishes, as io.Copy
// would, but holds a buffer only while a frame is copied, not while it
// waits for one: a relay with many connections open and unused then
// holds none for them.
func (c *FramedConn) WriteTo(w io.Writer) (int64, error) {
	var n int64
	var one [1]byte
	for {
		k, err := c.Read(one[:])
		if k == 0 {
			if err == io.EOF {
				return n, nil
			}
			if err != nil {
				return n, err
			}
			continue
		}
		bufp := framedBuffers.Get().(*[]byte)
		buf := *bufp
		buf[0] = one[0]
		m := 1
		c.readMu.Lock()
		left := c.left
		c.readMu.Unlock()
		var rerr error
		if left > 0 {
			var r int
			r, rerr = io.ReadFull(c, buf[1:1+min(left, len(buf)-1)])
			m += r
		}
		wn, werr := w.Write(buf[:m])
		framedBuffers.Put(bufp)
		n += int64(wn)
		switch {
		case werr != nil:
			return n, werr
		case wn < m:
			return n, io.ErrShortWrite
		case rerr != nil:
			return n, rerr
		}
	}
}

// framedBuffers are WriteTo's buffers.
var framedBuffers = sync.Pool{New: func() any {
	b := make([]byte, 32<<10)
	return &b
}}

// failed says what an error of the stream means for a reader.
func (c *FramedConn) failed(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() || c.closed.Load() {
		return err
	}
	// Not the error itself, so that nobody takes the end of the stream
	// for the end of the connection.
	return fmt.Errorf("%w (%v)", ErrBrokenOff, err)
}

// Write sends bytes to the far side.
func (c *FramedConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	switch {
	case c.broken != nil:
		return 0, c.broken
	case c.finished:
		return 0, errFinished
	}
	written := 0
	for len(p) > 0 {
		n := min(len(p), maxFrame)
		if err := c.frame(p[:n]); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// frame writes one frame in one write. A frame that the stream took only
// part of leaves nothing that could be framed after it: the stream is
// ended, and the far side learns that the connection was broken off.
func (c *FramedConn) frame(data []byte) error {
	c.buf = append(c.buf[:0], byte(len(data)>>8), byte(len(data)))
	c.buf = append(c.buf, data...)
	n, err := c.stream.Write(c.buf)
	if err != nil && n > 0 && n < len(c.buf) {
		c.broken = err
		c.closed.Store(true)
		c.stream.Close()
	}
	return err
}

// CloseWrite says that this side has finished sending. The far side's
// bytes can still be read.
func (c *FramedConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.finish()
}

func (c *FramedConn) finish() error {
	if c.finished || c.broken != nil {
		return c.broken
	}
	c.finished = true
	return c.frame(nil)
}

// Close says that this side has finished, if it has not, and closes the
// stream: the end of a connection, as closing a TCP socket is. A stream
// that does not take the end within a moment is closed without it.
func (c *FramedConn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	c.stream.SetWriteDeadline(time.Now().Add(closeLinger))
	c.writeMu.Lock()
	c.finish()
	c.writeMu.Unlock()
	return c.stream.Close()
}

// Abort closes the stream without saying that this side has finished, so
// that the far side takes the connection for failed.
func (c *FramedConn) Abort() error {
	c.closed.Store(true)
	return c.stream.Close()
}

func (c *FramedConn) LocalAddr() net.Addr                { return c.stream.LocalAddr() }
func (c *FramedConn) RemoteAddr() net.Addr               { return c.stream.RemoteAddr() }
func (c *FramedConn) SetDeadline(t time.Time) error      { return c.stream.SetDeadline(t) }
func (c *FramedConn) SetReadDeadline(t time.Time) error  { return c.stream.SetReadDeadline(t) }
func (c *FramedConn) SetWriteDeadline(t time.Time) error { return c.stream.SetWriteDeadline(t) }
