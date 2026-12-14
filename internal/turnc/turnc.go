// SPDX-License-Identifier: AGPL-3.0-or-later

// Package turnc is a TURN client (RFC 8656), as a browser's is: an
// allocation on a relay, over UDP, TCP or TLS, a permission and a channel
// for one peer, the allocation kept up while it is used, as a socket that
// sends to that peer. The messages are Chrome's: a binding first, an
// allocation asked for without credentials and then with them, no
// FINGERPRINT, data sent in indications until the channel is bound.
package turnc

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/stunmsg"
)

// Methods and attributes of TURN (RFC 8656, 17, 18).
const (
	allocate         = 0x0003
	refresh          = 0x0004
	sendIndication   = 0x0016
	dataIndication   = 0x0017
	createPermission = 0x0008
	channelBind      = 0x0009

	classSuccess = 0x0100
	classError   = 0x0110

	attrErrorCode          = 0x0009
	attrChannelNumber      = 0x000C
	attrLifetime           = 0x000D
	attrXORPeerAddress     = 0x0012
	attrData               = 0x0013
	attrRealm              = 0x0014
	attrNonce              = 0x0015
	attrXORRelayedAddress  = 0x0016
	attrRequestedTransport = 0x0019

	// channel is the channel the peer is bound to: the first, as a
	// browser binds it.
	channel = 0x4000
	// lifetime is what the allocation asks for, and refreshes.
	lifetime = 600 * time.Second
	// permitEvery and bindEvery keep a permission (5 minutes) and a
	// channel (10 minutes) up.
	permitEvery = 4 * time.Minute
	bindEvery   = 8 * time.Minute
)

// Credentials are a relay's long-term credentials.
type Credentials struct {
	Username string
	Password string
}

// ErrRefused is a relay that turned the credentials down.
var ErrRefused = errors.New("turnc: the relay refused the credentials")

// Carrier is how messages go to the relay.
type Carrier interface {
	Send(b []byte) error
	// Recv returns the next message, good until the next call.
	Recv() ([]byte, error)
	Close() error
	LocalAddr() net.Addr
	// Reliable says whether what is sent arrives (a stream): nothing is
	// sent again.
	Reliable() bool
}

// OverUDP is a carrier of datagrams to relay over pc.
func OverUDP(pc net.PacketConn, relay net.Addr) Carrier {
	return &udpCarrier{pc: pc, to: relay, buf: make([]byte, 64<<10)}
}

type udpCarrier struct {
	pc  net.PacketConn
	to  net.Addr
	buf []byte
}

func (u *udpCarrier) Send(b []byte) error { _, err := u.pc.WriteTo(b, u.to); return err }
func (u *udpCarrier) Recv() ([]byte, error) {
	n, _, err := u.pc.ReadFrom(u.buf)
	return u.buf[:n], err
}
func (u *udpCarrier) Close() error        { return u.pc.Close() }
func (u *udpCarrier) LocalAddr() net.Addr { return u.pc.LocalAddr() }
func (u *udpCarrier) Reliable() bool      { return false }

// OverStream is a carrier over a stream to the relay (TCP, or TLS over
// it): messages one after the other, channel data padded to 4 bytes.
func OverStream(c net.Conn) Carrier {
	return &streamCarrier{c: c, r: bufio.NewReaderSize(c, 64<<10), buf: make([]byte, 64<<10)}
}

type streamCarrier struct {
	c   net.Conn
	r   *bufio.Reader
	buf []byte
	mu  sync.Mutex
}

func (s *streamCarrier) Send(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b[0]&0xc0 == 0x40 && len(b)%4 != 0 {
		b = append(b, make([]byte, 4-len(b)%4)...)
	}
	_, err := s.c.Write(b)
	return err
}

func (s *streamCarrier) Recv() ([]byte, error) {
	if _, err := io.ReadFull(s.r, s.buf[:4]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(s.buf[2:4]))
	head, pad := 4, 0
	if s.buf[0]&0xc0 == 0 {
		head = stunmsg.Header
	} else if n%4 != 0 {
		pad = 4 - n%4
	}
	if head+n+pad > len(s.buf) {
		return nil, errors.New("turnc: a message larger than any")
	}
	if _, err := io.ReadFull(s.r, s.buf[4:head+n+pad]); err != nil {
		return nil, err
	}
	return s.buf[:head+n], nil
}

func (s *streamCarrier) Close() error        { return s.c.Close() }
func (s *streamCarrier) LocalAddr() net.Addr { return s.c.LocalAddr() }
func (s *streamCarrier) Reliable() bool      { return true }

// Conn is an allocation that sends to one peer: a socket whose packets go
// to the peer through the relay, whatever address they are written to.
type Conn struct {
	car   Carrier
	peer  *net.UDPAddr
	creds Credentials

	mu      sync.Mutex
	realm   string
	nonce   string
	key     string
	waiting map[[12]byte]chan *stunmsg.Message

	relayed *net.UDPAddr
	bound   atomic.Bool
	in      chan []byte
	rd      deadline
	once    sync.Once
	done    chan struct{}
	err     error
}

// Dial allocates on the relay car reaches, with creds, a relay for peer;
// the Conn owns car.
func Dial(ctx context.Context, car Carrier, creds Credentials, peer *net.UDPAddr) (*Conn, error) {
	c := &Conn{car: car, peer: peer, creds: creds, waiting: map[[12]byte]chan *stunmsg.Message{},
		in: make(chan []byte, 256), done: make(chan struct{}), rd: deadline{moved: make(chan struct{})}}
	go c.read()
	fail := func(err error) (*Conn, error) {
		c.close(err)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	// As a browser: a binding to learn its address, not waited for.
	var id [12]byte
	rand.Read(id[:])
	car.Send(stunmsg.New(stunmsg.BindingRequest, id).B)

	m, err := c.transact(ctx, allocate, false, func(b *stunmsg.Builder) {
		b.Add(attrRequestedTransport, []byte{17, 0, 0, 0})
	})
	if err != nil {
		return fail(err)
	}
	m, err = c.authenticated(ctx, m, allocate, func(b *stunmsg.Builder) {
		b.Add(attrRequestedTransport, []byte{17, 0, 0, 0})
	})
	if err != nil {
		return fail(err)
	}
	if a, ok := m.Get(attrXORRelayedAddress); ok {
		if ip, port, ok := stunmsg.ParseXORAddress(a.Value, m.ID); ok {
			c.relayed = &net.UDPAddr{IP: ip, Port: port}
		}
	}
	life := lifetime
	if a, ok := m.Get(attrLifetime); ok && len(a.Value) == 4 {
		life = time.Duration(binary.BigEndian.Uint32(a.Value)) * time.Second
	}
	if err := c.permit(ctx); err != nil {
		return fail(err)
	}
	go c.keep(life)
	return c, nil
}

// authenticated asks again, with the credentials, where m asked for them
// (401), or for a fresh nonce (438); else m stands.
func (c *Conn) authenticated(ctx context.Context, m *stunmsg.Message, method uint16, add func(*stunmsg.Builder)) (*stunmsg.Message, error) {
	for tried := range 2 {
		if m.Kind != method|classError {
			break
		}
		code := errorCode(m)
		if tried > 0 && code == 400 {
			// Credentials that do not check: some relays say 401
			// again, some 400.
			return nil, ErrRefused
		}
		if code != 401 && code != 438 {
			return nil, fmt.Errorf("turnc: the relay answered %d", code)
		}
		realm, _ := m.Get(attrRealm)
		nonce, _ := m.Get(attrNonce)
		c.mu.Lock()
		if len(realm.Value) > 0 {
			c.realm = string(realm.Value)
		}
		c.nonce = string(nonce.Value)
		c.key = stunmsg.LongTermKey(c.creds.Username, c.realm, c.creds.Password)
		c.mu.Unlock()
		var err error
		if m, err = c.transact(ctx, method, true, add); err != nil {
			return nil, err
		}
	}
	if m.Kind != method|classSuccess {
		if errorCode(m) == 401 {
			return nil, ErrRefused
		}
		return nil, fmt.Errorf("turnc: the relay answered %d", errorCode(m))
	}
	return m, nil
}

func errorCode(m *stunmsg.Message) int {
	a, ok := m.Get(attrErrorCode)
	if !ok || len(a.Value) < 4 {
		return 0
	}
	return int(a.Value[2]&7)*100 + int(a.Value[3])
}

// transact sends a request of method, signed if auth, and returns the
// answer: again and again over UDP until one comes.
func (c *Conn) transact(ctx context.Context, method uint16, auth bool, add func(*stunmsg.Builder)) (*stunmsg.Message, error) {
	var id [12]byte
	rand.Read(id[:])
	b := stunmsg.New(method, id)
	add(b)
	if auth {
		c.mu.Lock()
		b.Add(stunmsg.AttrUsername, []byte(c.creds.Username))
		b.Add(attrRealm, []byte(c.realm))
		b.Add(attrNonce, []byte(c.nonce))
		key := c.key
		c.mu.Unlock()
		b.Integrity(key)
	}
	ch := make(chan *stunmsg.Message, 1)
	c.mu.Lock()
	c.waiting[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiting, id)
		c.mu.Unlock()
	}()
	wait := 500 * time.Millisecond
	if c.car.Reliable() {
		wait = 39500 * time.Millisecond
	}
	for range 7 {
		if err := c.car.Send(b.B); err != nil {
			return nil, err
		}
		t := time.NewTimer(wait)
		select {
		case m := <-ch:
			t.Stop()
			return m, nil
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-c.done:
			t.Stop()
			return nil, c.err
		case <-t.C:
		}
		wait = min(wait*2, 4*time.Second)
	}
	return nil, errors.New("turnc: the relay does not answer")
}

// permit asks for a permission to the peer.
func (c *Conn) permit(ctx context.Context) error {
	add := func(b *stunmsg.Builder) {
		b.Add(attrXORPeerAddress, stunmsg.XORAddress(c.peer.IP, c.peer.Port, idOf(b)))
	}
	m, err := c.transact(ctx, createPermission, true, add)
	if err != nil {
		return err
	}
	_, err = c.authenticated(ctx, m, createPermission, add)
	return err
}

// bind binds the channel to the peer.
func (c *Conn) bind(ctx context.Context) error {
	add := func(b *stunmsg.Builder) {
		b.Add(attrChannelNumber, []byte{channel >> 8, channel & 0xff, 0, 0})
		b.Add(attrXORPeerAddress, stunmsg.XORAddress(c.peer.IP, c.peer.Port, idOf(b)))
	}
	m, err := c.transact(ctx, channelBind, true, add)
	if err != nil {
		return err
	}
	if _, err := c.authenticated(ctx, m, channelBind, add); err != nil {
		return err
	}
	c.bound.Store(true)
	return nil
}

func idOf(b *stunmsg.Builder) [12]byte {
	var id [12]byte
	copy(id[:], b.B[8:20])
	return id
}

// keep binds the channel, a moment after the first packets, and keeps
// the allocation, the permission and the channel up until the Conn is
// closed; then it lets the allocation go.
func (c *Conn) keep(life time.Duration) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-c.done
		cancel()
	}()
	after := func(d time.Duration) bool {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
			return true
		case <-c.done:
			return false
		}
	}
	if !after(50*time.Millisecond) || c.bind(ctx) != nil {
		return
	}
	refreshAt := max(life-time.Minute, life/2)
	start := time.Now()
	lastRefresh, lastPermit, lastBind := start, start, start
	for after(15 * time.Second) {
		now := time.Now()
		if now.Sub(lastRefresh) >= refreshAt {
			lastRefresh = now
			add := func(b *stunmsg.Builder) {
				b.Add(attrLifetime, binary.BigEndian.AppendUint32(nil, uint32(lifetime/time.Second)))
			}
			if m, err := c.transact(ctx, refresh, true, add); err == nil {
				c.authenticated(ctx, m, refresh, add)
			}
		}
		if now.Sub(lastPermit) >= permitEvery {
			lastPermit = now
			c.permit(ctx)
		}
		if now.Sub(lastBind) >= bindEvery {
			lastBind = now
			c.bind(ctx)
		}
	}
}

func (c *Conn) read() {
	for {
		b, err := c.car.Recv()
		if err != nil {
			c.close(err)
			return
		}
		if len(b) >= 4 && b[0]&0xc0 == 0x40 {
			if binary.BigEndian.Uint16(b[0:2]) == channel {
				n := int(binary.BigEndian.Uint16(b[2:4]))
				if 4+n <= len(b) {
					c.deliver(b[4 : 4+n])
				}
			}
			continue
		}
		m, ok := stunmsg.Parse(b)
		if !ok {
			continue
		}
		if m.Kind == dataIndication {
			if d, ok := m.Get(attrData); ok {
				c.deliver(d.Value)
			}
			continue
		}
		c.mu.Lock()
		ch := c.waiting[m.ID]
		c.mu.Unlock()
		if ch != nil {
			cp, _ := stunmsg.Parse(append([]byte(nil), b...))
			select {
			case ch <- cp:
			default:
			}
		}
	}
}

func (c *Conn) deliver(b []byte) {
	select {
	case c.in <- append([]byte(nil), b...):
	default:
	}
}

func (c *Conn) close(err error) {
	c.once.Do(func() {
		c.err = err
		close(c.done)
		c.car.Close()
	})
}

// ReadFrom reads a packet from the peer.
func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		timeout, stop, moved := c.rd.wait()
		select {
		case p := <-c.in:
			stop()
			return copy(b, p), c.peer, nil
		case <-c.done:
			stop()
			return 0, nil, net.ErrClosed
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		case <-moved:
			stop()
		}
	}
}

// WriteTo sends a packet to the peer: in the channel once it is bound,
// in an indication until then.
func (c *Conn) WriteTo(b []byte, _ net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, net.ErrClosed
	default:
	}
	if c.bound.Load() {
		out := make([]byte, 4, 4+len(b)+3)
		binary.BigEndian.PutUint16(out[0:2], channel)
		binary.BigEndian.PutUint16(out[2:4], uint16(len(b)))
		out = append(out, b...)
		return len(b), c.car.Send(out)
	}
	var id [12]byte
	rand.Read(id[:])
	m := stunmsg.New(sendIndication, id)
	m.Add(attrXORPeerAddress, stunmsg.XORAddress(c.peer.IP, c.peer.Port, id))
	m.Add(attrData, b)
	return len(b), c.car.Send(m.B)
}

// Close lets the allocation go (a refresh of no lifetime) and closes.
func (c *Conn) Close() error {
	select {
	case <-c.done:
		return nil
	default:
	}
	if c.key != "" {
		var id [12]byte
		rand.Read(id[:])
		b := stunmsg.New(refresh, id)
		b.Add(attrLifetime, []byte{0, 0, 0, 0})
		c.mu.Lock()
		b.Add(stunmsg.AttrUsername, []byte(c.creds.Username))
		b.Add(attrRealm, []byte(c.realm))
		b.Add(attrNonce, []byte(c.nonce))
		key := c.key
		c.mu.Unlock()
		b.Integrity(key)
		c.car.Send(b.B)
	}
	c.close(net.ErrClosed)
	return nil
}

// Relayed is the address the relay sends to the peer from.
func (c *Conn) Relayed() *net.UDPAddr { return c.relayed }

func (c *Conn) LocalAddr() net.Addr                { return c.car.LocalAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { c.rd.set(t); return nil }
func (c *Conn) SetReadDeadline(t time.Time) error  { c.rd.set(t); return nil }
func (c *Conn) SetWriteDeadline(t time.Time) error { return nil }

// deadline is a time, and a channel closed whenever it moves.
type deadline struct {
	mu    sync.Mutex
	at    time.Time
	moved chan struct{}
}

func (d *deadline) set(t time.Time) {
	d.mu.Lock()
	d.at = t
	close(d.moved)
	d.moved = make(chan struct{})
	d.mu.Unlock()
}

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
