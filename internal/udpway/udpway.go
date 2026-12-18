// SPDX-License-Identifier: AGPL-3.0-or-later

// Package udpway is what the quic way does with packets below QUIC: it
// scrambles them with a password, so that they are not seen to be QUIC at
// all, and it spreads them over a range of the server's UDP ports, moving
// from one to the next, so that one port blocked or slowed is soon left.
package udpway

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20"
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

// Hopper is the client's end of a range of ports: one socket that sends to
// one of the server's ports at a time, moving to another chosen at random
// every so often, and takes what comes from any of them as from the server.
type Hopper struct {
	conn  *net.UDPConn
	ip    netip.Addr
	ports []uint16
	every time.Duration
	peer  *net.UDPAddr

	port   atomic.Uint32
	moveAt atomic.Int64

	// first is what is sent to each port before the first packet to it
	// (Greet); greeted, the port it was last sent to.
	first   string
	greetMu sync.Mutex
	greeted uint16
}

// Greet has h send the packets kind sends first (FirstPackets) to each
// port before its first packet there: a port is a flow of its own to a
// filter. Called before h is used.
func (h *Hopper) Greet(kind string) { h.first = kind }

// NewHopper hops over ports of ip with conn, an unconnected socket, moving
// every so often. The peer it reports for every packet is ip at the first
// port.
func NewHopper(conn *net.UDPConn, ip netip.Addr, ports []uint16, every time.Duration) (*Hopper, error) {
	if len(ports) == 0 {
		return nil, errors.New("udpway: no ports to hop over")
	}
	h := &Hopper{conn: conn, ip: ip.Unmap(), ports: ports, every: every, peer: net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip.Unmap(), ports[0]))}
	h.move()
	return h, nil
}

// move goes to another port, at random.
func (h *Hopper) move() {
	n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(h.ports))))
	h.port.Store(uint32(h.ports[n.Int64()]))
	h.moveAt.Store(time.Now().Add(h.every).UnixNano())
}

// Port returns the port packets are sent to now.
func (h *Hopper) Port() uint16 { return uint16(h.port.Load()) }

func (h *Hopper) WriteTo(p []byte, _ net.Addr) (int, error) {
	if h.every > 0 && time.Now().UnixNano() >= h.moveAt.Load() {
		h.move()
	}
	to := netip.AddrPortFrom(h.ip, h.Port())
	if h.first != "" {
		h.greetMu.Lock()
		first := h.greeted != to.Port()
		h.greeted = to.Port()
		h.greetMu.Unlock()
		if first {
			for _, b := range FirstPackets(h.first) {
				h.conn.WriteToUDPAddrPort(b, to)
			}
		}
	}
	return h.conn.WriteToUDPAddrPort(p, to)
}

func (h *Hopper) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, from, err := h.conn.ReadFromUDPAddrPort(p)
		if err != nil {
			return 0, h.peer, err
		}
		if from.Addr().Unmap() == h.ip {
			return n, h.peer, nil
		}
	}
}

func (h *Hopper) Close() error                       { return h.conn.Close() }
func (h *Hopper) LocalAddr() net.Addr                { return h.conn.LocalAddr() }
func (h *Hopper) SetDeadline(t time.Time) error      { return h.conn.SetDeadline(t) }
func (h *Hopper) SetReadDeadline(t time.Time) error  { return h.conn.SetReadDeadline(t) }
func (h *Hopper) SetWriteDeadline(t time.Time) error { return h.conn.SetWriteDeadline(t) }
func (h *Hopper) SetReadBuffer(n int) error          { return h.conn.SetReadBuffer(n) }
func (h *Hopper) SetWriteBuffer(n int) error         { return h.conn.SetWriteBuffer(n) }

// Sockets is the server's end of a range of ports: many sockets, read as
// one. What is sent to a client goes out of the socket it last sent to, so
// that a NAT in front of it lets the answer in.
type Sockets struct {
	conns []*net.UDPConn
	in    chan packet
	done  chan struct{}
	once  sync.Once
	errMu sync.Mutex
	err   error

	mu   sync.Mutex
	last map[netip.AddrPort]int // the socket each client last sent to
	seen map[netip.AddrPort]time.Time

	// deadline is closed when the read deadline passes; a new one is made
	// for each deadline set.
	dlMu     sync.Mutex
	deadline chan struct{}
	timer    *time.Timer
}

type packet struct {
	b    []byte
	from netip.AddrPort
	via  int
}

// lastKept bounds how long the socket a client last sent to is kept.
const lastKept = 10 * time.Minute

// NewSockets reads conns as one.
func NewSockets(conns []*net.UDPConn) *Sockets {
	s := &Sockets{conns: conns, in: make(chan packet, 1024), done: make(chan struct{}),
		last: map[netip.AddrPort]int{}, seen: map[netip.AddrPort]time.Time{}}
	for i, c := range conns {
		go s.read(i, c)
	}
	return s
}

func (s *Sockets) read(i int, c *net.UDPConn) {
	for {
		buf := make([]byte, 2048)
		n, from, err := c.ReadFromUDPAddrPort(buf)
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
		case s.in <- packet{b: buf[:n], from: from, via: i}:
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
		now := time.Now()
		s.mu.Lock()
		s.last[pk.from] = pk.via
		s.seen[pk.from] = now
		if len(s.seen) > 4096 {
			for a, t := range s.seen {
				if now.Sub(t) > lastKept {
					delete(s.seen, a)
					delete(s.last, a)
				}
			}
		}
		s.mu.Unlock()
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
	s.mu.Lock()
	i := s.last[to]
	s.mu.Unlock()
	return s.conns[i].WriteToUDPAddrPort(p, to)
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
