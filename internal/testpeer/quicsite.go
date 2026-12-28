// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
)

// QUICSite is a site over QUIC that sends Body on every stream, whatever name it is asked
// for, and keeps the port each packet came from.
type QUICSite struct {
	Addr *net.UDPAddr
	Body []byte

	conn net.PacketConn
	ln   *quic.Listener

	mu    sync.Mutex
	ports map[int]bool
}

// NewQUICSite returns a site on a port of ip, an address of this machine, whose body has
// size bytes.
func NewQUICSite(ip net.IP, size int) (*QUICSite, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"*.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		return nil, err
	}
	s := &QUICSite{Addr: conn.LocalAddr().(*net.UDPAddr), Body: make([]byte, size), conn: conn, ports: map[int]bool{}}
	rand.Read(s.Body)
	s.ln, err = quic.Listen(notingPorts{conn, s}, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	go s.serve()
	return s, nil
}

// notingPorts is the site's socket.
type notingPorts struct {
	net.PacketConn
	s *QUICSite
}

func (c notingPorts) ReadFrom(p []byte) (int, net.Addr, error) {
	n, from, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		c.s.mu.Lock()
		c.s.ports[from.(*net.UDPAddr).Port] = true
		c.s.mu.Unlock()
	}
	return n, from, err
}

func (s *QUICSite) serve() {
	for {
		conn, err := s.ln.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			for {
				stream, err := conn.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func() {
					stream.Write(s.Body)
					stream.Close()
				}()
			}
		}()
	}
}

// Close closes the site.
func (s *QUICSite) Close() {
	s.ln.Close()
	s.conn.Close()
}

// Ports returns the ports packets came from since it was last asked.
func (s *QUICSite) Ports() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []int
	for port := range s.ports {
		out = append(out, port)
	}
	clear(s.ports)
	return out
}

// appPort is a UDP port of an application, from which it speaks to one address: a socket
// for quic-go, which tells its connections' paths apart by the socket's own address.
type appPort struct {
	net.PacketConn
	own, to *net.UDPAddr
}

var appPorts atomic.Int32

func (p appPort) ReadFrom(b []byte) (int, net.Addr, error) {
	n, _, err := p.PacketConn.ReadFrom(b)
	return n, p.to, err
}

func (p appPort) LocalAddr() net.Addr { return p.own }

func (s *QUICSite) transport(conn net.PacketConn) *quic.Transport {
	return &quic.Transport{Conn: appPort{conn, &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: int(appPorts.Add(1))}, s.Addr}}
}

// Connect connects to the site under a name, as a browser does, from conn, a port of an
// application's from which the site is reached. The port is the caller's to close.
func (s *QUICSite) Connect(conn net.PacketConn, name string, within time.Duration) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	return s.transport(conn).Dial(ctx, s.Addr, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"h3"}},
		&quic.Config{HandshakeIdleTimeout: within, KeepAlivePeriod: time.Second})
}

// Load loads the site's body over a connection, and checks it. At half of it half is
// called, if given.
func (s *QUICSite) Load(conn *quic.Conn, half func()) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	stream.SetDeadline(time.Now().Add(30 * time.Second))
	stream.Write([]byte("go"))
	stream.Close()
	got := make([]byte, len(s.Body))
	if _, err := io.ReadFull(stream, got[:len(got)/2]); err != nil {
		return fmt.Errorf("the first half: %w", err)
	}
	if half != nil {
		half()
	}
	if _, err := io.ReadFull(stream, got[len(got)/2:]); err != nil {
		return fmt.Errorf("the second half: %w", err)
	}
	if !bytes.Equal(got, s.Body) {
		return errors.New("the body came damaged")
	}
	return nil
}

// GoOn has a connection go on from another port of the application's, as browsers do where
// the line got worse or another network came up, and returns why it could not.
func (s *QUICSite) GoOn(on *quic.Conn, conn net.PacketConn, within time.Duration) error {
	path, err := on.AddPath(s.transport(conn))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	if err := path.Probe(ctx); err != nil {
		return err
	}
	return path.Switch()
}
