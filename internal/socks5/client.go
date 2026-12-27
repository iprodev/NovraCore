// SPDX-License-Identifier: AGPL-3.0-or-later

package socks5

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// Client reaches destinations through a SOCKS5 proxy, with a name and
// password if it has them (RFC 1929).
type Client struct {
	// Server is the proxy, as host:port.
	Server   string
	Username string
	Password string
	// Dial makes the connection to the proxy; a plain TCP dialer if nil.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Within, if set, is how long the proxy has to take the connection and let the
	// client in.
	Within time.Duration
	// Keep, if set, is told of each UDP socket opened towards the proxy's relay
	// before anything is sent over it; an error has it not used.
	Keep func(*net.UDPConn) error
}

func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{Timeout: 15 * time.Second}).DialContext
	}
	return dial(ctx, "tcp", c.Server)
}

// An UnreachedError is of a proxy that was not reached, or did not let the client in. What
// was wanted through it has no part in that, as it may have in every other error.
type UnreachedError struct{ Err error }

func (e *UnreachedError) Error() string { return e.Err.Error() }
func (e *UnreachedError) Unwrap() error { return e.Err }

// open connects to the proxy, and signs in; what fails is an UnreachedError.
func (c *Client) open(ctx context.Context) (net.Conn, error) {
	if c.Within > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Within)
		defer cancel()
	}
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, &UnreachedError{err}
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if err := c.greet(conn); err != nil {
		conn.Close()
		return nil, &UnreachedError{err}
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

// greet chooses how the client signs in, and signs in.
func (c *Client) greet(rw io.ReadWriter) error {
	methods := []byte{methodNoAuth}
	if c.Username != "" {
		methods = []byte{methodUserPass, methodNoAuth}
	}
	if _, err := rw.Write(append([]byte{version5, byte(len(methods))}, methods...)); err != nil {
		return err
	}
	var choice [2]byte
	if _, err := io.ReadFull(rw, choice[:]); err != nil {
		return err
	}
	if choice[0] != version5 {
		return fmt.Errorf("%w: version %d", ErrProtocol, choice[0])
	}
	switch choice[1] {
	case methodNoAuth:
		return nil
	case methodUserPass:
		if c.Username == "" {
			return fmt.Errorf("%w: the proxy wants a name and password", ErrAuth)
		}
		if len(c.Username) > 255 || len(c.Password) > 255 {
			return fmt.Errorf("%w: the name or password is too long", ErrAuth)
		}
		msg := append([]byte{1, byte(len(c.Username))}, c.Username...)
		msg = append(append(msg, byte(len(c.Password))), c.Password...)
		if _, err := rw.Write(msg); err != nil {
			return err
		}
		var status [2]byte
		if _, err := io.ReadFull(rw, status[:]); err != nil {
			return err
		}
		if status[1] != 0 {
			return fmt.Errorf("%w: the proxy turned the name and password down", ErrAuth)
		}
		return nil
	}
	return fmt.Errorf("%w: the proxy wants authentication method %d", ErrProtocol, choice[1])
}

// request asks for cmd to dst, and reads the address the proxy gives:
// where its relay is, for a UDP association (an IP address; zero if it
// gives a name, or the relay is at the proxy's own address).
func request(rw io.ReadWriter, cmd byte, dst []byte) (netip.AddrPort, error) {
	if _, err := rw.Write(append([]byte{version5, cmd, 0}, dst...)); err != nil {
		return netip.AddrPort{}, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(rw, rep[:]); err != nil {
		return netip.AddrPort{}, err
	}
	if rep[0] != version5 {
		return netip.AddrPort{}, fmt.Errorf("%w: version %d", ErrProtocol, rep[0])
	}
	var n int
	switch rep[3] {
	case transport.AddrTypeIPv4:
		n = 4
	case transport.AddrTypeIPv6:
		n = 16
	case transport.AddrTypeDomain:
		var l [1]byte
		if _, err := io.ReadFull(rw, l[:]); err != nil {
			return netip.AddrPort{}, err
		}
		n = int(l[0])
	default:
		return netip.AddrPort{}, fmt.Errorf("%w: address type %d", ErrProtocol, rep[3])
	}
	raw := make([]byte, n+2)
	if _, err := io.ReadFull(rw, raw); err != nil {
		return netip.AddrPort{}, err
	}
	if code := transport.DialCode(rep[1]); code != transport.DialOK {
		return netip.AddrPort{}, &transport.DialError{Code: code}
	}
	port := binary.BigEndian.Uint16(raw[n:])
	if rep[3] == transport.AddrTypeDomain {
		return netip.AddrPortFrom(netip.Addr{}, port), nil
	}
	ip, _ := netip.AddrFromSlice(raw[:n])
	return netip.AddrPortFrom(ip, port), nil
}

// DialStream reaches dst through the proxy.
func (c *Client) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	conn, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := request(conn, cmdConnect, transport.AppendAddress(nil, dst)); err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	return conn, nil
}

// DialPacket opens a flow of datagrams to dst through the proxy (UDP
// ASSOCIATE): what is written goes to dst, what is read came from it.
func (c *Client) DialPacket(ctx context.Context, dst transport.Address) (net.Conn, error) {
	control, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		control.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { control.SetDeadline(time.Now()) })
	defer stop()
	// The client's own address is not known here: all zeros, as RFC
	// 1928 allows.
	bound, err := request(control, cmdAssociate, []byte{transport.AddrTypeIPv4, 0, 0, 0, 0, 0, 0})
	if err != nil {
		control.Close()
		return nil, err
	}
	control.SetDeadline(time.Time{})
	// A relay at an unspecified address is at the proxy's.
	relay := bound.Addr()
	if !relay.IsValid() || relay.IsUnspecified() {
		host, _, _ := net.SplitHostPort(c.Server)
		if a, err := netip.ParseAddr(host); err == nil {
			relay = a
		} else if ra, ok := control.RemoteAddr().(*net.TCPAddr); ok {
			relay = ra.AddrPort().Addr()
		}
	}
	udp, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(relay.Unmap(), bound.Port())))
	if err == nil && c.Keep != nil {
		if err = c.Keep(udp); err != nil {
			udp.Close()
		}
	}
	if err != nil {
		control.Close()
		return nil, err
	}
	pc := &packetFlow{UDPConn: udp, control: control, dst: dst}
	// The association lasts as long as its control connection.
	go func() {
		io.Copy(io.Discard, control)
		pc.Close()
	}()
	return pc, nil
}

// packetFlow is a flow of datagrams to one destination through a SOCKS5
// proxy's relay.
type packetFlow struct {
	*net.UDPConn
	control net.Conn
	dst     transport.Address
	once    sync.Once
}

func (p *packetFlow) Write(b []byte) (int, error) {
	msg := append(transport.AppendAddress([]byte{0, 0, 0}, p.dst), b...)
	if _, err := p.UDPConn.Write(msg); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (p *packetFlow) Read(b []byte) (int, error) {
	buf := make([]byte, 65535)
	for {
		n, err := p.UDPConn.Read(buf)
		if err != nil {
			return 0, err
		}
		_, payload, err := parseDatagram(buf[:n])
		if err != nil {
			continue // not one of the relay's
		}
		return copy(b, payload), nil
	}
}

func (p *packetFlow) Close() error {
	p.once.Do(func() {
		p.control.Close()
		p.UDPConn.Close()
	})
	return nil
}
