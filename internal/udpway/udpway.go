// SPDX-License-Identifier: AGPL-3.0-or-later

// Package udpway is what the quic way does with packets below QUIC: it
// scrambles them with a password, so that they are not seen to be QUIC at
// all, and it spreads them over a range of the server's UDP ports, moving
// from one to the next, so that one port blocked or slowed is soon left, and
// one the network stops after so many packets is left before (Limits).
package udpway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"

	"github.com/iprodev/novracore/internal/udpsrc"
)

// nonceSize is what scrambling adds to each packet.
const nonceSize = chacha20.NonceSize

// Overhead is how many bytes scrambling adds to a packet.
const Overhead = nonceSize

// Scramble returns pc with every packet scrambled under password, both ways, so that all of
// it looks random: a random nonce, and then the packet, of which ChaCha20's stream under a key
// from the password is XORed over what QUIC shows in the clear. Of a packet of its handshake,
// which has a long header, that is all of it: what is in the first of them is sealed with keys
// that anybody can make. Of any other it is the header, which is at the front (headMost); the
// rest is sealed by QUIC, and goes as it is. (Until core v0.105.0 all of every packet was
// XORed.) It is not meant to keep the packets secret, which QUIC does.
func Scramble(pc net.PacketConn, password string) net.PacketConn {
	return &scrambled{PacketConn: pc, key: sha256.Sum256(append([]byte(label), password...))}
}

const (
	// label goes into the key with the password. It is another than the one until core
	// v0.105.0: an end from then and one from now would make a connection and carry nothing
	// over it, and are strangers to each other instead.
	label = "novra/udpway 2 "
	// headMost is more than a short header is long: a byte of flags, a connection's name of
	// at most 20 bytes, and the packet's number, of at most 4. It is a block of the stream.
	headMost = 64
	// longHeader is set in the first byte of a packet with a long one.
	longHeader = 0x80
)

type scrambled struct {
	net.PacketConn
	key  [32]byte
	rbuf []byte // ReadFrom's: QUIC reads from one goroutine
}

// outgoing is for what is sent: room for it, and what nonces come from.
type outgoing struct {
	b      []byte
	nonces *mrand.ChaCha8
}

var outgoings = sync.Pool{New: func() any {
	var seed [32]byte
	rand.Read(seed[:])
	return &outgoing{nonces: mrand.NewChaCha8(seed)}
}}

// xor hides the packet p, which goes with nonce; or shows it, if it came with it.
func (s *scrambled) xor(nonce, p []byte, came bool) {
	stream, err := chacha20.NewUnauthenticatedCipher(s.key[:], nonce)
	if err != nil {
		panic(err) // the key and nonce sizes are fixed
	}
	first, head := p[0], p[:min(len(p), headMost)]
	stream.XORKeyStream(head, head)
	if came {
		first = p[0]
	}
	if rest := p[len(head):]; first&longHeader != 0 {
		stream.XORKeyStream(rest, rest)
	}
}

// hide appends p to o.b as it goes.
func (s *scrambled) hide(o *outgoing, p []byte) {
	at := len(o.b)
	o.b = append(append(o.b, make([]byte, nonceSize)...), p...)
	nonce := o.b[at : at+nonceSize]
	o.nonces.Read(nonce)
	s.xor(nonce, o.b[at+nonceSize:], false)
}

func (s *scrambled) WriteTo(p []byte, addr net.Addr) (int, error) {
	o := outgoings.Get().(*outgoing)
	defer outgoings.Put(o)
	o.b = o.b[:0]
	s.hide(o, p)
	if _, err := s.PacketConn.WriteTo(o.b, addr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// TakesSegments and WriteSegments: see Segments.
func (s *scrambled) TakesSegments() bool {
	below, ok := s.PacketConn.(Segments)
	return ok && below.TakesSegments()
}

func (s *scrambled) WriteSegments(b []byte, size int, addr net.Addr) error {
	o := outgoings.Get().(*outgoing)
	defer outgoings.Put(o)
	o.b = o.b[:0]
	for p := range slices.Chunk(b, size) {
		s.hide(o, p)
	}
	return s.PacketConn.(Segments).WriteSegments(o.b, size+nonceSize, addr)
}

func (s *scrambled) ReadFrom(p []byte) (int, net.Addr, error) {
	if cap(s.rbuf) < len(p)+nonceSize {
		s.rbuf = make([]byte, len(p)+nonceSize)
	}
	buf := s.rbuf[:len(p)+nonceSize]
	for {
		n, addr, err := s.PacketConn.ReadFrom(buf)
		if err != nil {
			return 0, addr, err
		}
		if n <= nonceSize {
			continue // not one of ours
		}
		s.xor(buf[:nonceSize], buf[nonceSize:n], true)
		return copy(p, buf[nonceSize:n]), addr, nil
	}
}

// SetReadBuffer and SetWriteBuffer are what QUIC asks of a socket; they are
// passed on where the socket below can take them.
func (s *scrambled) SetReadBuffer(n int) error  { return setReadBuffer(s.PacketConn, n) }
func (s *scrambled) SetWriteBuffer(n int) error { return setWriteBuffer(s.PacketConn, n) }

func setReadBuffer(pc net.PacketConn, n int) error {
	if c, ok := pc.(interface{ SetReadBuffer(int) error }); ok {
		c.SetReadBuffer(n)
	}
	return nil
}

func setWriteBuffer(pc net.PacketConn, n int) error {
	if c, ok := pc.(interface{ SetWriteBuffer(int) error }); ok {
		c.SetWriteBuffer(n)
	}
	return nil
}

// Segments is a packet connection that takes many packets to one peer at once, which costs
// the system about as much as one alone. QUIC gives a connection packets so if it has these.
type Segments interface {
	// TakesSegments reports whether it does.
	TakesSegments() bool
	// WriteSegments sends the packets in b to addr. Each is size bytes long, but for the
	// last, which may be shorter.
	WriteSegments(b []byte, size int, addr net.Addr) error
}

// Sockets is the server's end of a range of ports: many sockets, read as
// one. What is sent to a client goes out of the socket it last sent to, and
// from the address of this machine it sent to, so that a NAT in front of it
// lets the answer in.
type Sockets struct {
	conns []*udpsrc.Conn
	in    chan packet
	done  chan struct{}
	once  sync.Once
	errMu sync.Mutex
	err   error

	last udpsrc.Lately[sentTo] // of each client

	// deadline is closed when the read deadline passes; a new one is made
	// for each deadline set.
	dlMu     sync.Mutex
	deadline chan struct{}
	timer    *time.Timer
}

type packet struct {
	b    *[2048]byte
	size int
	from netip.AddrPort
	to   sentTo
}

// sentTo is where a client sent to: the socket, and the address.
type sentTo struct {
	socket int
	at     netip.Addr
}

// NewSockets reads conns as one.
func NewSockets(conns []*net.UDPConn) *Sockets {
	s := &Sockets{in: make(chan packet, 1024), done: make(chan struct{})}
	for _, c := range conns {
		s.conns = append(s.conns, udpsrc.New(c))
	}
	for i, c := range s.conns {
		go s.read(i, c)
	}
	return s
}

// received are the buffers packets are read into.
var received = sync.Pool{New: func() any { return new([2048]byte) }}

func (s *Sockets) read(i int, c *udpsrc.Conn) {
	for {
		buf := received.Get().(*[2048]byte)
		n, from, at, err := c.ReadPacket(buf[:])
		if err != nil {
			s.errMu.Lock()
			if s.err == nil {
				s.err = err
			}
			s.errMu.Unlock()
			s.Close()
			return
		}
		select {
		case s.in <- packet{b: buf, size: n, from: from, to: sentTo{i, at}}:
		case <-s.done:
			return
		}
	}
}

func (s *Sockets) ReadFrom(p []byte) (int, net.Addr, error) {
	s.dlMu.Lock()
	deadline := s.deadline
	s.dlMu.Unlock()
	select {
	case <-deadline:
		return 0, nil, os.ErrDeadlineExceeded
	case pk := <-s.in:
		s.last.Put(pk.from, pk.to, time.Now())
		n := copy(p, pk.b[:pk.size])
		received.Put(pk.b)
		return n, net.UDPAddrFromAddrPort(pk.from), nil
	case <-s.done:
		s.errMu.Lock()
		err := s.err
		s.errMu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return 0, nil, err
	}
}

func (s *Sockets) WriteTo(p []byte, addr net.Addr) (int, error) {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return 0, errors.New("udpway: not a UDP address")
	}
	to := ua.AddrPort()
	last := s.last.Get(to)
	return s.conns[last.socket].WritePacket(p, to, last.at)
}

// TakesSegments and WriteSegments: see Segments.
func (s *Sockets) TakesSegments() bool { return s.conns[0].TakesSegments() }

func (s *Sockets) WriteSegments(b []byte, size int, addr net.Addr) error {
	ua, ok := addr.(*net.UDPAddr)
	if !ok {
		return errors.New("udpway: not a UDP address")
	}
	to := ua.AddrPort()
	last := s.last.Get(to)
	return s.conns[last.socket].WriteSegments(b, size, to, last.at)
}

func (s *Sockets) Close() error {
	s.once.Do(func() {
		close(s.done)
		for _, c := range s.conns {
			c.Close()
		}
	})
	return nil
}

func (s *Sockets) LocalAddr() net.Addr { return s.conns[0].LocalAddr() }

func (s *Sockets) SetDeadline(t time.Time) error    { return s.SetReadDeadline(t) }
func (s *Sockets) SetWriteDeadline(time.Time) error { return nil }

// SetReadDeadline makes ReadFrom return at t, or not at all if t is zero.
func (s *Sockets) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if t.IsZero() {
		s.deadline = nil
		return nil
	}
	ch := make(chan struct{})
	s.deadline = ch
	if d := time.Until(t); d <= 0 {
		close(ch)
	} else {
		s.timer = time.AfterFunc(d, func() { close(ch) })
	}
	return nil
}

func (s *Sockets) SetReadBuffer(n int) error {
	for _, c := range s.conns {
		c.SetReadBuffer(n)
	}
	return nil
}

func (s *Sockets) SetWriteBuffer(n int) error {
	for _, c := range s.conns {
		c.SetWriteBuffer(n)
	}
	return nil
}

// Listen opens a socket on host for each port, the first given apart.
func Listen(ctx context.Context, host string, ports []uint16) ([]*net.UDPConn, error) {
	var lc net.ListenConfig
	var out []*net.UDPConn
	for _, p := range ports {
		c, err := lc.ListenPacket(ctx, "udp", net.JoinHostPort(host, itoa(p)))
		if err != nil {
			for _, o := range out {
				o.Close()
			}
			return nil, err
		}
		out = append(out, c.(*net.UDPConn))
	}
	return out, nil
}

func itoa(p uint16) string {
	if p == 0 {
		return "0"
	}
	var b [5]byte
	i := len(b)
	for p > 0 {
		i--
		b[i] = byte('0' + p%10)
		p /= 10
	}
	return string(b[i:])
}
