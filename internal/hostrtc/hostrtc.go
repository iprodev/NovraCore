// SPDX-License-Identifier: AGPL-3.0-or-later

// Package hostrtc opens WebRTC data channels with a WebRTC of the host's
// own, a browser's: the WebView's RTCPeerConnection in the Android app.
// What goes on the wire is then the browser's in every packet, its ICE,
// its DTLS and its SCTP, not an imitation of them. The host opens each
// peer connection and tells what comes; a Bridge turns that into streams,
// and has the engine's own go in the place of a browser that cannot.
package hostrtc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/transport"
)

// Host is the host's WebRTC.
type Host interface {
	// Open starts a peer connection, named id in what follows, with one
	// data channel, and answers its offer with answer, its mid set to the
	// offer's. Servers, if not empty, are RTCIceServers as JSON, and then
	// only what they relay is used. It must not block: what comes is told
	// to the Bridge, through Opened, Received, Sent, None, Closed and
	// Unable.
	Open(id int64, answer, servers string) error
	// Send sends message seq (1, 2, ...) on id's channel. The host tells
	// Sent once the channel's buffer is low with it in.
	Send(id, seq int64, data []byte) error
	// Close ends peer connection id.
	Close(id int64)
}

const (
	// chunk is the most a message carries.
	chunk = 16 << 10
	// window is how much may be with the host, not yet told Sent, before
	// a write waits.
	window = 1 << 20
)

// Bridge is a Host's data channels, as streams.
type Bridge struct {
	// Logger, if set, is told how the host's connections go (Note), at
	// debug.
	Logger *slog.Logger

	host  Host
	mu    sync.Mutex
	next  int64
	conns map[int64]*conn
	over  string // why no more channels are asked of the host (Over)
}

// New returns a Bridge for host.
func New(host Host) *Bridge {
	return &Bridge{host: host, conns: map[int64]*conn{}}
}

func (b *Bridge) take(id int64) *conn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.conns[id]
}

// unable is why the host's WebRTC can open no channel, on whatever network.
type unable string

func (why unable) Error() string { return string(why) }

// Dial opens a data channel with answer and servers (Host.Open), once it
// is open, or with own where the host's WebRTC cannot (transport.HostRTC).
func (b *Bridge) Dial(ctx context.Context, answer, servers string, own transport.OwnRTC) (net.Conn, error) {
	c := &conn{b: b, opened: make(chan struct{}), none: make(chan string, 1), data: make(chan []byte, 64), done: make(chan struct{}),
		room: make(chan struct{}), rd: newDeadline(), wd: newDeadline(), heard: sync.OnceFunc(func() { phase.Heard(ctx, phase.Outside) })}
	b.mu.Lock()
	over := b.over
	if over == "" {
		b.next++
		c.id = b.next
		b.conns[c.id] = c
	}
	b.mu.Unlock()
	if over != "" {
		return own(ctx, over)
	}
	if err := b.host.Open(c.id, answer, servers); err != nil {
		c.end(err)
		return nil, c.failed()
	}

	// The engine's own, in the place of the host's or beside it, once begun.
	type opened struct {
		conn net.Conn
		err  error
	}
	var beside chan opened
	var ownErr error // how it failed
	octx, leave := context.WithCancel(ctx)
	defer func() {
		leave()
		if beside != nil { // what it opens now is for nobody
			go func() {
				if o := <-beside; o.conn != nil {
					o.conn.Close()
				}
			}()
		}
	}()
	begin := func(why string) {
		if beside != nil || ownErr != nil {
			return
		}
		phase.Moves(ctx)
		to := make(chan opened, 1)
		beside = to
		go func() {
			conn, err := own(octx, why)
			to <- opened{conn, err}
		}()
	}
	for done := c.done; ; {
		select {
		case <-c.opened:
			return c, nil
		case why := <-c.none:
			begin(why)
		case <-done:
			var why unable
			if !errors.As(c.err, &why) && beside == nil {
				return nil, c.failed()
			}
			begin(string(why))
			done = nil
		case o := <-beside:
			beside = nil
			if o.err == nil {
				c.Close()
				return o.conn, nil
			}
			ownErr = o.err
		case <-ctx.Done():
			c.Close()
			return nil, ctx.Err()
		}
		if done == nil && ownErr != nil {
			return nil, ownErr
		}
	}
}

// failed is why c did not open.
func (c *conn) failed() error { return fmt.Errorf("the device's WebRTC: %w", c.err) }

// Opened tells that id's channel is open.
func (b *Bridge) Opened(id int64) {
	if c := b.take(id); c != nil {
		c.openOnce.Do(func() { close(c.opened) })
	}
}

// Received gives a message of id's channel. It returns once it is taken,
// or the channel is gone.
func (b *Bridge) Received(id int64, data []byte) {
	c := b.take(id)
	if c == nil || len(data) == 0 {
		return
	}
	select {
	case c.data <- append([]byte(nil), data...):
	case <-c.done:
	}
}

// Sent tells that id's messages up to seq are on their way.
func (b *Bridge) Sent(id, seq int64) {
	c := b.take(id)
	if c == nil {
		return
	}
	c.mu.Lock()
	for len(c.sizes) > 0 && c.acked < seq {
		c.acked++
		c.inflight -= c.sizes[0]
		c.sizes = c.sizes[1:]
	}
	close(c.room)
	c.room = make(chan struct{})
	c.mu.Unlock()
}

// Closed tells that id's peer connection ended: why, if failure is not
// empty.
func (b *Bridge) Closed(id int64, failure string) {
	c := b.take(id)
	if c == nil {
		return
	}
	err := errors.New("the data channel was closed")
	if failure != "" {
		err = errors.New(failure)
	}
	c.end(err)
}

// Unable tells that id's peer connection ended since the host's WebRTC
// cannot open one, whatever the network, and why.
func (b *Bridge) Unable(id int64, why string) {
	if c := b.take(id); c != nil {
		c.end(unable(why))
	}
}

// None tells that id's peer connection, which goes on, has found no address
// of the device for so long that the host's WebRTC may not be able to, and
// says so in words.
func (b *Bridge) None(id int64, why string) {
	if c := b.take(id); c != nil {
		select {
		case c.none <- why:
		default:
		}
	}
}

// Note tells how id's connection goes, for the log.
func (b *Bridge) Note(id int64, text string) {
	if b.Logger != nil && text != "" {
		b.Logger.Debug("the device's WebRTC", "channel", id, "says", text)
	}
	if c := b.take(id); c != nil && answered(text) {
		c.heard()
	}
}

// answered reports whether what the page tells in a note (page.js) says that a relay, or the
// server, answered. An error of a relay's from 700 on is the browser's own: it did not.
func answered(text string) bool {
	switch text {
	case "ICE connected", "ICE completed":
		return true
	}
	if strings.HasPrefix(text, "a relay gave ") {
		return true
	}
	_, rest, ok := strings.Cut(text, " answered ")
	code, _, _ := strings.Cut(rest, " ")
	n, err := strconv.Atoi(code)
	return ok && err == nil && n > 0 && n < 700
}

// Gone tells that the host's WebRTC is gone, and every channel with it:
// they end, and those not open yet as with Unable.
func (b *Bridge) Gone(why string) {
	b.mu.Lock()
	conns := make([]*conn, 0, len(b.conns))
	for _, c := range b.conns {
		conns = append(conns, c)
	}
	b.mu.Unlock()
	for _, c := range conns {
		c.end(unable(why))
	}
}

// Over tells that the host's WebRTC is gone and does not come back: no
// more channels are asked of it.
func (b *Bridge) Over(why string) {
	b.mu.Lock()
	b.over = why
	b.mu.Unlock()
	b.Gone(why)
}

// conn is one data channel.
type conn struct {
	b        *Bridge
	id       int64
	heard    func() // something came from a relay, or the server
	opened   chan struct{}
	openOnce sync.Once
	none     chan string // no address of the device was found so far (None)
	data     chan []byte
	left     []byte
	done     chan struct{}
	once     sync.Once
	err      error
	rd, wd   *deadline

	mu       sync.Mutex
	seq      int64
	acked    int64
	inflight int
	sizes    []int // of the messages not yet told Sent, in order
	room     chan struct{}
	writing  sync.Mutex
}

func (c *conn) end(err error) {
	c.once.Do(func() {
		c.err = err
		close(c.done)
		c.b.mu.Lock()
		delete(c.b.conns, c.id)
		c.b.mu.Unlock()
	})
}

func (c *conn) Read(p []byte) (int, error) {
	if len(c.left) == 0 {
		timeout, stop, moved := c.rd.wait()
		select {
		case d := <-c.data:
			stop()
			c.left = d
		case <-c.done:
			stop()
			// What came before the end is still read.
			select {
			case d := <-c.data:
				c.left = d
			default:
				return 0, net.ErrClosed
			}
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		case <-moved:
			stop()
			return c.Read(p)
		}
	}
	n := copy(p, c.left)
	c.left = c.left[n:]
	return n, nil
}

func (c *conn) Write(p []byte) (int, error) {
	c.writing.Lock()
	defer c.writing.Unlock()
	written := 0
	for len(p) > 0 {
		n := min(len(p), chunk)
		if err := c.wait(n); err != nil {
			return written, err
		}
		c.mu.Lock()
		c.seq++
		seq := c.seq
		c.inflight += n
		c.sizes = append(c.sizes, n)
		c.mu.Unlock()
		if err := c.b.host.Send(c.id, seq, append([]byte(nil), p[:n]...)); err != nil {
			c.end(err)
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// wait waits until n more bytes fit in the window.
func (c *conn) wait(n int) error {
	for {
		c.mu.Lock()
		fits, room := c.inflight == 0 || c.inflight+n <= window, c.room
		c.mu.Unlock()
		if fits {
			return nil
		}
		timeout, stop, moved := c.wd.wait()
		select {
		case <-room:
			stop()
		case <-moved:
			stop()
		case <-c.done:
			stop()
			return net.ErrClosed
		case <-timeout:
			return os.ErrDeadlineExceeded
		}
	}
}

func (c *conn) Close() error {
	select {
	case <-c.done:
		return nil
	default:
	}
	c.end(net.ErrClosed)
	c.b.host.Close(c.id)
	return nil
}

func (c *conn) LocalAddr() net.Addr  { return addr("device") }
func (c *conn) RemoteAddr() net.Addr { return addr("webrtc") }

func (c *conn) SetDeadline(t time.Time) error {
	c.rd.set(t)
	c.wd.set(t)
	return nil
}

func (c *conn) SetReadDeadline(t time.Time) error  { c.rd.set(t); return nil }
func (c *conn) SetWriteDeadline(t time.Time) error { c.wd.set(t); return nil }

type addr string

func (a addr) Network() string { return "webrtc" }
func (a addr) String() string  { return string(a) }

// deadline is a time, and a channel closed whenever it moves.
type deadline struct {
	mu    sync.Mutex
	at    time.Time
	moved chan struct{}
}

func newDeadline() *deadline { return &deadline{moved: make(chan struct{})} }

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	d.at = t
	close(d.moved)
	d.moved = make(chan struct{})
	d.mu.Unlock()
}

// wait gives what fires when the deadline passes (nil if there is none;
// at once if it has), what stops that, and what fires when it moves.
func (d *deadline) wait() (<-chan time.Time, func(), <-chan struct{}) {
	d.mu.Lock()
	at, moved := d.at, d.moved
	d.mu.Unlock()
	if at.IsZero() {
		return nil, func() {}, moved
	}
	t := time.NewTimer(time.Until(at))
	return t.C, func() { t.Stop() }, moved
}
