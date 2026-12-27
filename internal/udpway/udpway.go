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
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"

	"github.com/iprodev/novracore/internal/udpsrc"
)

// nonceSize is what scrambling adds to each packet.
const nonceSize = chacha20.NonceSize

// Overhead is how many bytes scrambling adds to a packet.
const Overhead = nonceSize

// Scramble returns pc with every packet scrambled under password, both
// ways: a random nonce, then the packet XORed with ChaCha20's stream under
// a key from the password. It hides what QUIC shows in the clear (its
// header, and the handshake's names); it is not meant to keep the packets
// secret, which QUIC does.
func Scramble(pc net.PacketConn, password string) net.PacketConn {
	key := sha256.Sum256(append([]byte("novra/udpway "), password...))
	return &scrambled{PacketConn: pc, key: key}
}

type scrambled struct {
	net.PacketConn
	key  [32]byte
	pool sync.Pool
	rbuf []byte // ReadFrom's: QUIC reads from one goroutine
}

func (s *scrambled) xor(nonce, dst, src []byte) {
	c, err := chacha20.NewUnauthenticatedCipher(s.key[:], nonce)
	if err != nil {
		panic(err) // the key and nonce sizes are fixed
	}
	c.XORKeyStream(dst, src)
}

func (s *scrambled) WriteTo(p []byte, addr net.Addr) (int, error) {
	buf, _ := s.pool.Get().(*[]byte)
	if buf == nil || cap(*buf) < len(p)+nonceSize {
		b := make([]byte, 0, max(len(p)+nonceSize, 2048))
		buf = &b
	}
	out := (*buf)[:nonceSize+len(p)]
	rand.Read(out[:nonceSize])
	s.xor(out[:nonceSize], out[nonceSize:], p)
	_, err := s.PacketConn.WriteTo(out, addr)
	s.pool.Put(buf)
	if err != nil {
		return 0, err
	}
	return len(p), nil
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
		s.xor(buf[:nonceSize], p, buf[nonceSize:n])
		return n - nonceSize, addr, nil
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
	b    []byte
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

func (s *Sockets) read(i int, c *udpsrc.Conn) {
	for {
		buf := make([]byte, 2048)
		n, from, at, err := c.ReadPacket(buf)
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
		case s.in <- packet{b: buf[:n], from: from, to: sentTo{i, at}}:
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
		return copy(p, pk.b), net.UDPAddrFromAddrPort(pk.from), nil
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
