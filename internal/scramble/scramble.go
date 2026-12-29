// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scramble does to a TCP connection what the quic way's scrambling
// (udpway.Scramble) does to QUIC's packets: from the first byte to the last,
// all that is seen of it is random. Nothing of a protocol is seen, no header
// and no name. It is not meant to keep what is sent secret, which the session
// inside does.
//
// Each side is a random nonce and then what it sends, XORed with ChaCha20's
// stream under a key from the password: all of the first pieces it writes, in
// which the session's handshake goes, whose keys are not random to look at;
// and after them no more than what is not random there. The session is a
// stream of messages, from its first byte on, and each is sealed, which is
// random, behind two bytes that say how long it is: those two are XORed, and
// the rest goes as it is. (Until core v0.105.0 all of it was, which took a
// server more of its time than the session's own seal.)
//
// A packet of QUIC's is as long as it is; what goes first over TCP would be
// as long each time, too. So the first pieces each side writes, in the
// stream, say how long they are and are followed by as many bytes to be
// thrown away as chance has it, and what is long is cut where chance has it:
// the sizes of a connection's first packets are random. After them the
// stream is what is sent, and nothing more.
//
// The client's stream begins with its clock and a proof, made with the
// password, of the clock and the nonce; random to look at as the rest. So
// the server knows, by a connection's first packet alone, whether it comes
// from a holder of the password, and whether it was sent before: one
// recorded and sent again is told by its nonce, or by its clock.
//
// There is a second form (Uneven), in which the client's first packet does
// not have as many bits set as what is random has. A server reads either.
package scramble

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20"
)

const (
	nonceSize = chacha20.NonceSize
	// sized is how many pieces of each side have a size drawn for them.
	sized = 8
	// headSize is what each of them has in front: how many bytes it
	// carries, and how many after them are to be thrown away.
	headSize = 4
	// pieceMost is the longest such a piece is, all in all, and cutLeast the
	// least it carries of what is longer.
	pieceMost = 1300
	cutLeast  = 100
	// writeMost is the most that is written at once after them of what is not to be
	// changed (Write), for it is copied.
	writeMost = 32 << 10
	// A client's stream begins with its clock and the proof.
	clockSize = 8
	proofSize = 16
)

// ErrNotOurs is what a server reads that no holder of the password sent, or
// that was sent before: it is not to be answered.
var ErrNotOurs = errors.New("scramble: not from a holder of the password, or sent before")

// Conn is one end of a scrambled connection.
type Conn struct {
	net.Conn
	key    [32]byte
	client bool
	// fresh is the server's: whether a connection of this nonce, made when
	// clock says, is to be taken.
	fresh func(nonce []byte, clock time.Time) bool

	wmu   sync.Mutex
	out   *chacha20.Cipher
	wrote int // pieces written, to sized
	went  lengths
	rng   *mrand.Rand // nil, once they are

	rmu  sync.Mutex
	r    *bufio.Reader // of the first pieces; nil, once they were read
	in   *chacha20.Cipher
	read int // pieces read, to sized
	left int // bytes left of the piece being read
	pad  int // and to be thrown away after them
	came lengths
	ours error
}

// lengths is where a stream of messages is, each of them two bytes that say how long it is
// and as many after them.
type lengths struct {
	left int  // bytes of the message that is on, still to come
	half bool // the first of the two came, and said high
	high byte
}

// over goes on over p, the next of the stream. each is given, one by one, the bytes of it
// that say how long a message is, to be changed, and returns what they say.
func (l *lengths) over(p []byte, each func(b []byte) byte) {
	for len(p) > 0 {
		if l.left > 0 {
			n := min(l.left, len(p))
			l.left, p = l.left-n, p[n:]
			continue
		}
		said := each(p[:1])
		if p = p[1:]; !l.half {
			l.half, l.high = true, said
			continue
		}
		l.half, l.left = false, int(l.high)<<8|int(said)
	}
}

func asItIs(b []byte) byte { return b[0] }

// hides changes a byte that goes, and shows one that came; both say what it is.
func (c *Conn) hides(b []byte) byte {
	said := b[0]
	c.out.XORKeyStream(b, b)
	return said
}

func (c *Conn) shows(b []byte) byte {
	c.in.XORKeyStream(b, b)
	return b[0]
}

// Client is the client's end of a connection scrambled under password, over
// conn.
func Client(conn net.Conn, password string) *Conn {
	c := over(conn, password)
	c.client = true
	return c
}

// Server is the server's end. fresh is asked once, as the first packet is
// read, whether a connection of this nonce, made when clock says, is to be
// taken; where it is not, or the first packet is not from a holder of the
// password, Read says ErrNotOurs.
func Server(conn net.Conn, password string, fresh func(nonce []byte, clock time.Time) bool) *Conn {
	first := &either{Conn: conn, password: password}
	c := over(first, password)
	first.opens = c.opens
	c.fresh = fresh
	return c
}

// label goes into the key with the password. It is another than the one until core v0.105.0,
// when all of a connection was XORed: an end from then and one from now would read each other's
// first pieces and no more, and are strangers to each other instead.
const label = "novra/scramble 2 "

func over(conn net.Conn, password string) *Conn {
	var seed [32]byte
	rand.Read(seed[:])
	return &Conn{
		Conn: conn, key: sha256.Sum256(append([]byte(label), password...)),
		r: bufio.NewReaderSize(conn, 4<<10), rng: mrand.New(mrand.NewChaCha8(seed)),
	}
}

func (c *Conn) cipher(nonce []byte) *chacha20.Cipher {
	s, err := chacha20.NewUnauthenticatedCipher(c.key[:], nonce)
	if err != nil {
		panic(err) // the key and nonce sizes are fixed
	}
	return s
}

// proof is that a holder of the password made nonce when clock says.
func (c *Conn) proof(nonce, clock []byte) []byte {
	h := hmac.New(sha256.New, c.key[:])
	h.Write(nonce)
	h.Write(clock)
	return h.Sum(nil)[:proofSize]
}

// buffers are for what is written: a piece, or as much as is copied at once.
var buffers = sync.Pool{New: func() any { return new([writeMost]byte) }}

// Write writes p, the next of a stream of messages: where it begins and ends among them is
// all one.
func (c *Conn) Write(p []byte) (int, error) { return c.write(p, false) }

// WriteOwn is Write for whoever has no more use for p, which is changed: after the first
// pieces nothing is copied, and all of it goes in one write.
func (c *Conn) WriteOwn(p []byte) (int, error) { return c.write(p, true) }

func (c *Conn) write(p []byte, own bool) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if own && c.wrote == sized {
		c.went.over(p, c.hides)
		return c.Conn.Write(p)
	}
	buf := buffers.Get().(*[writeMost]byte)
	defer buffers.Put(buf)
	written := 0
	for len(p) > 0 {
		var n int
		b, plain := buf[:0], 0
		if c.out == nil {
			b = append(b, make([]byte, nonceSize)...)
			rand.Read(b)
			c.out, plain = c.cipher(b), nonceSize
			if c.client {
				clock := binary.BigEndian.AppendUint64(nil, uint64(time.Now().Unix()))
				b = append(append(b, clock...), c.proof(b[:nonceSize], clock)...)
			}
		}
		if c.wrote < sized {
			room := pieceMost - len(b) - headSize
			n = min(len(p), cutLeast+c.rng.IntN(room-cutLeast+1))
			pad := c.rng.IntN(room - n + 1)
			b = binary.BigEndian.AppendUint16(b, uint16(n))
			b = binary.BigEndian.AppendUint16(b, uint16(pad))
			b = append(append(b, p[:n]...), make([]byte, pad)...)
			c.out.XORKeyStream(b[plain:], b[plain:])
			c.went.over(p[:n], asItIs)
			if c.wrote++; c.wrote == sized {
				c.rng = nil
			}
		} else {
			n = min(len(p), writeMost)
			b = append(b, p[:n]...)
			c.went.over(b, c.hides)
		}
		if _, err := c.Conn.Write(b); err != nil {
			return written, err
		}
		p, written = p[n:], written+n
	}
	return written, nil
}

func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if c.in == nil {
		nonce := make([]byte, nonceSize)
		if _, err := io.ReadFull(c.r, nonce); err != nil {
			return 0, err
		}
		c.in = c.cipher(nonce)
		if !c.client {
			var first [clockSize + proofSize]byte
			if _, err := io.ReadFull(c.r, first[:]); err != nil {
				return 0, err
			}
			c.in.XORKeyStream(first[:], first[:])
			clock := first[:clockSize]
			if !hmac.Equal(first[clockSize:], c.proof(nonce, clock)) ||
				!c.fresh(nonce, time.Unix(int64(binary.BigEndian.Uint64(clock)), 0)) {
				c.ours = ErrNotOurs
			}
		}
	}
	if c.ours != nil {
		return 0, c.ours
	}
	for c.left == 0 && (c.pad > 0 || c.read < sized) {
		if c.pad > 0 {
			// Read over, the stream going on past them.
			n, err := c.take(p[:min(len(p), c.pad)])
			c.pad -= n
			if err != nil {
				return 0, err
			}
			continue
		}
		var head [headSize]byte
		if _, err := io.ReadFull(c.r, head[:]); err != nil {
			return 0, err
		}
		c.in.XORKeyStream(head[:], head[:])
		c.left, c.pad = int(binary.BigEndian.Uint16(head[:])), int(binary.BigEndian.Uint16(head[2:]))
		c.read++
	}
	if c.left > 0 {
		n, err := c.take(p[:min(len(p), c.left)])
		c.left -= n
		c.came.over(p[:n], asItIs)
		return n, err
	}
	var n int
	var err error
	if c.r != nil && c.r.Buffered() > 0 {
		n, err = c.r.Read(p)
	} else {
		c.r = nil
		n, err = c.Conn.Read(p)
	}
	c.came.over(p[:n], c.shows)
	return n, err
}

// take reads some of the first pieces into p.
func (c *Conn) take(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.in.XORKeyStream(p[:n], p[:n])
	return n, err
}
