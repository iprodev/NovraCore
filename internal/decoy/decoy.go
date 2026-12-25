// SPDX-License-Identifier: AGPL-3.0-or-later

// Package decoy keeps a filter on the way to a TLS server from reading which
// server is asked for, without the server knowing anything of it. Such a
// filter reads the name in the first message, the ClientHello, and lets a
// connection through, cuts it, or carries only its first packets, by that
// name.
//
// With a decoy (Client) it sees a whole ClientHello for another name, one that
// it lets through, in the place of the beginning of the real one. The decoy's
// packet goes through fewer routers than there are to the server, and is lost
// on the way; the server says that something is missing, and the system sends
// that again, which is then the real message (send). It takes a round trip
// more. Neither the name nor how far the server is can be known from here:
// names come from the settings, what was learned of them is kept by network
// (Known), and the distance is measured (Distance).
//
// With an urgent byte (Urgent) in the middle of the name what the filter reads
// is no name: TCP carries a byte marked urgent among the others, and the
// server's system takes it out.
//
// In two pieces (Split, Disorder, Records) it reads the name only where it puts
// them together again as the server does.
//
// They all change what is seen and nothing that is meant: where one cannot be
// done, the ClientHello goes as it is.
package decoy

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
)

// Supported reports whether decoys can be sent from this system.
func Supported() bool { return supported }

// Fake makes what is seen in the place of a ClientHello: a TLS record of at
// most so many bytes with one that is whole, for the name that is to be read.
type Fake func(most int) ([]byte, error)

// Conn is a TCP connection on which a TLS client is about to start, its
// ClientHello, the first thing written, sent in a form of its own.
type Conn struct {
	*net.TCPConn
	// Sent, if set, is called once the ClientHello went in that form.
	Sent  func()
	hello func(b []byte) error
	// behind: a decoy goes ahead of it, and may arrive.
	behind bool

	mu     sync.Mutex
	said   bool
	err    error
	judged bool // arrived is known
	// arrived: the server has the decoy, and took it for the ClientHello.
	arrived bool
}

// Client is c with a decoy ahead of its ClientHello, which goes through ttl
// routers.
func Client(c *net.TCPConn, fake Fake, ttl int) *Conn {
	return &Conn{TCPConn: c, behind: true, hello: func(b []byte) error {
		seen, err := fake(len(b) - leastBehind)
		if err != nil {
			return errors.Join(errNothingSent, err)
		}
		real, err := recut(b, len(seen))
		if err != nil {
			return errors.Join(errNothingSent, err)
		}
		return send(c, real, seen, ttl)
	}}
}

// Urgent is c with an urgent byte in the middle of the server's name in its
// ClientHello.
func Urgent(c *net.TCPConn) *Conn {
	return &Conn{TCPConn: c, hello: func(b []byte) error { return sendUrgent(c, b) }}
}

// leastBehind is how much of the real message goes behind the decoy at least:
// what tells the server that something is missing.
const leastBehind = 24

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.said && isHello(b) {
		c.said = true
		switch err := c.hello(b); {
		case err == nil:
			if c.Sent != nil {
				c.Sent()
			}
			return len(b), nil
		case !errors.Is(err, errNothingSent):
			return 0, err
		default:
			c.err = err // as it is, then
		}
	}
	c.said = true
	return c.TCPConn.Write(b)
}

// AsItIs is why the ClientHello went as it is; nil where it went as it was to,
// or not yet.
func (c *Conn) AsItIs() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Read sees, as the first bytes come, whether it is the decoy they answer.
func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	if n > 0 {
		c.judge(true)
	}
	return n, err
}

// Close sees whether the decoy arrived where nothing answered.
func (c *Conn) Close() error {
	c.judge(false)
	return c.TCPConn.Close()
}

// Arrived reports whether the decoy was taken by the server, also once c is
// closed.
func (c *Conn) Arrived() bool {
	c.judge(false)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.arrived
}

// judge notes whether the decoy arrived, once: nothing had to be sent again,
// and the server answers, for which it needs the beginning, or acknowledged all
// that was sent.
func (c *Conn) judge(answered bool) {
	if !c.behind {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.judged || !c.said || c.err != nil {
		return
	}
	c.judged = true
	n, all, ok := again(c.TCPConn)
	c.arrived = ok && n == 0 && (answered || all)
}

// errNothingSent is why nothing of a message went: it may go as it is.
var errNothingSent = errors.New("decoy: nothing was sent")

const (
	recordHeader    = 5
	recordHandshake = 0x16
	clientHello     = 1
)

// isHello reports whether b is one TLS record that holds a ClientHello, or
// begins one.
func isHello(b []byte) bool {
	return len(b) > recordHeader+4 && b[0] == recordHandshake && b[recordHeader] == clientHello &&
		recordHeader+int(binary.BigEndian.Uint16(b[3:])) == len(b)
}

// recut is record b as two, the first of n bytes.
func recut(b []byte, n int) ([]byte, error) {
	body := b[recordHeader:]
	if n <= recordHeader || n-recordHeader >= len(body) {
		return nil, errors.New("decoy: longer than what it stands for")
	}
	head := func(b []byte, n int) []byte { return binary.BigEndian.AppendUint16(b, uint16(n)) }
	out := make([]byte, 0, len(b)+recordHeader)
	out = append(head(append(out, b[:3]...), n-recordHeader), body[:n-recordHeader]...)
	return append(head(append(out, b[:3]...), len(body)-(n-recordHeader)), body[n-recordHeader:]...), nil
}
