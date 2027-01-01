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
// that again, which is then the real message (send). It takes two round trips
// more. What the decoy stands for has the real name in it (NameWithin), cut in the
// middle of its domain, so that no packet has that in one piece either. Neither the name nor how far the server is can be known from here:
// names come from the settings, what was learned of them is kept by network
// (Known), and the distance is measured (Known.TTL).
//
// Not every system sends the real message in the decoy's place: an old one may have copied
// what it was given (mayCopy), and sends the decoy itself again, which the server answers.
// There the decoy is a part of the real message, an extension that no server knows, right
// behind the real name; and it is what is ahead of it that is lost on the way (Inside).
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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/tlsfrag"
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
	// behind: a decoy goes ahead of it, and may arrive; inside: it has one in it.
	behind, inside bool
	// over is closed, once, when the connection is to be, where a decoy goes ahead.
	over func()

	mu     sync.Mutex
	said   bool
	err    error
	judged bool // arrived is known
	// arrived: the server has the decoy, and took it for the ClientHello; surely, as it
	// answered that.
	arrived, surely bool
	// answered: something was read. sound ends the wait for that where the server
	// has not acknowledged anything either.
	answered bool
	sound    *time.Timer
	// before is how many segments had been sent again when the ClientHello was to go.
	before int
}

// Client is c with a decoy ahead of its ClientHello, which goes through ttl
// routers. A read ends with os.ErrDeadlineExceeded where nothing at all came back
// from the server within soundWithin of what follows the decoy.
func Client(c *net.TCPConn, fake Fake, ttl int) *Conn {
	over := make(chan struct{})
	return &Conn{TCPConn: c, behind: true, over: sync.OnceFunc(func() { close(over) }), hello: func(b []byte) error {
		seen, err := fake(len(b) - leastBehind)
		if err != nil {
			return errors.Join(errNothingSent, err)
		}
		real, err := recut(b, len(seen))
		if err != nil {
			return errors.Join(errNothingSent, err)
		}
		return send(c, real, seen, ttl, over)
	}}
}

// Inside is c whose ClientHello has a decoy in it: seen, a whole record of TLS that shows
// another name, right behind the name of its own. What is ahead of seen goes through ttl
// routers and no farther, so that a filter reads seen first, at the beginning of a packet; the
// server says that something is missing, and the system sends that again. A read ends as with
// Client where nothing comes back.
func Inside(c *net.TCPConn, seen []byte, ttl int) *Conn {
	return &Conn{TCPConn: c, inside: true, hello: func(b []byte) error {
		at := bytes.Index(b, seen)
		if at <= 0 {
			return fmt.Errorf("%w: the message has no decoy in it", errNothingSent)
		}
		return outOfOrder(c, b[:at], b[at:], ttl)
	}}
}

// Urgent is c with an urgent byte in the middle of the server's name in its
// ClientHello.
func Urgent(c *net.TCPConn) *Conn {
	return &Conn{TCPConn: c, hello: func(b []byte) error { return sendUrgent(c, b) }}
}

const (
	// leastBehind is how much of the real message goes behind the decoy at least:
	// what tells the server that something is missing.
	leastBehind = 24
	// NameWithin is by which byte of a ClientHello's record its name is to end, for
	// a decoy to be seen in its place: one that is as long as browsers have them,
	// 517 bytes, less the headers of the records it is cut in (recut). What is behind
	// the decoy is seen as it is.
	NameWithin = 490
	// soundWithin is how long anything at all is waited for from the server once all
	// of the message went, or soundTrips round trips where that is longer: it
	// acknowledges what comes at once.
	soundWithin = time.Second
	soundTrips  = 4
)

func (c *Conn) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.said && isHello(b) {
		c.said = true
		c.before, _, _ = again(c.TCPConn)
		switch err := c.hello(b); {
		case err == nil:
			if c.Sent != nil {
				c.Sent()
			}
			c.listenLocked()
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
	if c.over != nil {
		c.over()
	}
	c.judge(false)
	return c.TCPConn.Close()
}

// listenLocked ends the wait for an answer behind a decoy, as its deadline would,
// where nothing at all comes from the server, not so much as that it has any of what
// was sent. A network that stops a connection without a word is told by that sooner
// than by the answer, which a server may take its time for.
func (c *Conn) listenLocked() {
	if !c.behind && !c.inside {
		return
	}
	then, ok := standingOf(c.TCPConn)
	if !ok {
		return
	}
	c.sound = time.AfterFunc(max(soundWithin, soundTrips*then.trip), func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if now, ok := standingOf(c.TCPConn); ok && !c.answered && now.apart == 0 && now.out >= then.out {
			c.TCPConn.SetReadDeadline(time.Now())
		}
	})
}

// standing is how a connection of TCP's stands, by what the system says of it.
type standing struct {
	stands bool          // neither end has closed it, and nothing cut it
	trip   time.Duration // a round trip, 0 if none was measured
	// out is how many segments went that were not acknowledged, and apart how many
	// of these the far end said it has beyond what is missing. Both are known on every
	// system; how many bytes were acknowledged is not, before Linux 4.1.
	out, apart int
}

// Trip is how long a round trip on c takes, as far as the system knows; 0 where it
// does not.
func Trip(c *net.TCPConn) time.Duration {
	s, _ := standingOf(c)
	return s.trip
}

// Arrived reports whether the decoy was taken by the server, also once c is
// closed; and whether that is sure, the server having answered it, or all that is known is that
// it has everything that was sent, and nothing had to go again.
func (c *Conn) Arrived() (arrived, surely bool) {
	c.judge(false)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.arrived, c.surely
}

// judge notes whether the decoy arrived, once: nothing had to be sent again since it went,
// and the server answers, for which it needs the beginning, or acknowledged all
// that was sent.
func (c *Conn) judge(answered bool) {
	if !c.behind && !c.inside {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if answered && !c.answered {
		c.answered = true
		if c.sound != nil {
			c.sound.Stop()
		}
	}
	if !c.behind || c.judged || !c.said || c.err != nil {
		return
	}
	c.judged = true
	n, all, ok := again(c.TCPConn)
	c.surely = ok && n == c.before && answered
	c.arrived = c.surely || ok && n == c.before && all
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

// recut is record b as several. The first n bytes of them, which a decoy is seen
// for, end where a record does, so that the packet behind the decoy begins with the
// header of another: a filter may drop one that does not. And the name is cut in the
// middle of its domain, on whichever side of that it is.
func recut(b []byte, n int) ([]byte, error) {
	body, at := b[recordHeader:], n-recordHeader
	if at <= 0 || at >= len(body) {
		return nil, errors.New("decoy: longer than what it stands for")
	}
	cuts := []int{at}
	switch _, name, _ := tlsfrag.NameAt(body); {
	case name > at:
		cuts = []int{at, name}
	case name > 0 && name < at-recordHeader:
		// The header of one more record comes out of the same n bytes.
		cuts = []int{name, at - recordHeader}
	}
	out, from := make([]byte, 0, len(b)+len(cuts)*recordHeader), 0
	for _, to := range append(cuts, len(body)) {
		out = append(out, record(b, body[from:to])...)
		from = to
	}
	return out, nil
}
