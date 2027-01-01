// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"github.com/iprodev/novracore/internal/tlsfrag"
)

// Three ways of sending a ClientHello that a filter may not put together again,
// each in two pieces written one after the other, with no pause: the server's
// system, or its TLS, does it by itself.

// Split is c with its ClientHello cut in two in the stream of TCP alone, after
// so many bytes: one record of TLS, whose beginning is a packet of its own. A
// filter that tells TLS by the first packet with something in it reads too
// little there.
func Split(c *net.TCPConn, first int) *Conn {
	return &Conn{TCPConn: c, hello: func(b []byte) error {
		at := min(max(first, 1), len(b)-1)
		return inTwo(c, b[:at], b[at:])
	}}
}

// Records is c with its ClientHello in two records of TLS, the first with so
// many bytes of it, never with a part of the server's name. A filter that puts
// the stream together and reads the first record alone does not come to the
// name.
func Records(c *net.TCPConn, first int) *Conn {
	return &Conn{TCPConn: c, hello: func(b []byte) error {
		body := b[recordHeader:]
		at := min(max(first, 1), len(body)-1)
		if ext, _, end := tlsfrag.NameAt(body); ext > 0 && at > ext && at < end {
			at = ext
		}
		return inTwo(c, record(b, body[:at]), record(b, body[at:]))
	}}
}

// Disorder is c with its ClientHello cut in two in the middle of the server's
// name, in the stream of TCP, the first piece going through one router and no
// farther. It is lost there, and the system sends it again once the server says
// that it has the second and not the first: a filter farther on sees what the
// message begins with last, and in no packet the name. It takes about a round trip
// more. c is to go straight over the network: through a tunnel of this device's,
// what is to be lost is lost inside it, and sent again there.
func Disorder(c *net.TCPConn) *Conn {
	return &Conn{TCPConn: c, hello: func(b []byte) error {
		_, at, _ := tlsfrag.NameAt(b[recordHeader:])
		if at == 0 {
			return fmt.Errorf("%w: no name to hide", errNothingSent)
		}
		return outOfOrder(c, b[:recordHeader+at], b[recordHeader+at:], 1)
	}}
}

// Disorders reports whether this system sends one piece ahead of another
// (Disorder).
func Disorders() bool { return disorders }

// inTwo writes two pieces, each of which leaves in a packet of its own.
func inTwo(c *net.TCPConn, first, second []byte) error {
	c.SetNoDelay(true)
	if n, err := c.Write(first); err != nil {
		if n == 0 {
			err = errors.Join(errNothingSent, err)
		}
		return err
	}
	_, err := c.Write(second)
	return err
}

// record is payload as a record of its own, of the kind and version of like.
func record(like, payload []byte) []byte {
	out := append(make([]byte, 0, recordHeader+len(payload)), like[:3]...)
	return append(binary.BigEndian.AppendUint16(out, uint16(len(payload))), payload...)
}

// isSix reports whether c goes over IPv6.
func isSix(c *net.TCPConn) bool {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	return ok && a.IP.To4() == nil
}
