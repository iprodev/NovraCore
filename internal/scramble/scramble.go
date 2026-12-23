// SPDX-License-Identifier: AGPL-3.0-or-later

// Package scramble does to a TCP connection what the quic way's scrambling
// (udpway.Scramble) does to QUIC's packets: from the first byte to the last,
// each side is a random nonce and then what it sends XORed with ChaCha20's
// stream under a key from the password. Nothing of a protocol is seen, no
// header and no name. It is not meant to keep what is sent secret, which the
// session inside does.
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
	// writeMost is the most scrambled at once after them.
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
	wbuf  []byte
	rng   *mrand.Rand

	rmu  sync.Mutex
	r    *bufio.Reader
	in   *chacha20.Cipher
	read int // pieces read, to sized
	left int // bytes left of the piece being read
	pad  int // and to be thrown away after them
	ours error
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

func over(conn net.Conn, password string) *Conn {
	var seed [32]byte
	rand.Read(seed[:])
	return &Conn{
		Conn: conn, key: sha256.Sum256(append([]byte("novra/scramble "), password...)),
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

func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	written := 0
	for len(p) > 0 {
		var n int
		b, plain := c.wbuf[:0], 0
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
			c.wrote++
		} else {
			n = min(len(p), writeMost)
			b = append(b, p[:n]...)
		}
		c.out.XORKeyStream(b[plain:], b[plain:])
		c.wbuf = b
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
		return n, err
	}
	return c.take(p)
}

// take reads some of the stream into p.
func (c *Conn) take(p []byte) (int, error) {
	var n int
	var err error
	if c.r.Buffered() > 0 || c.read < sized || c.left > 0 || c.pad > 0 {
		n, err = c.r.Read(p)
	} else {
		n, err = c.Conn.Read(p)
	}
	c.in.XORKeyStream(p[:n], p[:n])
	return n, err
}
