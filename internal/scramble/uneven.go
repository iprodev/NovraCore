// SPDX-License-Identifier: AGPL-3.0-or-later

package scramble

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"math/bits"
	mrand "math/rand/v2"
	"net"

	"golang.org/x/crypto/chacha20"
)

// The second form is the first one but for one packet, the client's first.
//
// China's firewall stopped a connection whose first packet from the client
// is of no protocol it knows, has little text in it, and has from 3.4 to 4.6
// bits set in a byte, on average: what is random has 4 (Wu et al., "How the
// Great Firewall of China Detects and Blocks Fully Encrypted Traffic",
// USENIX Security 2023). It looks at that packet alone. So bytes with few of
// their bits set, or with many, are strewn among that packet's, and it has
// fewer than 3.25 or more than 4.75. All that comes after it, and all that
// the server sends, is as in the first form.
//
// The packet begins with a seed, as uneven as what is strewn. The seed and
// the password say how many of the first form's bytes the packet holds, and
// how many bytes to be thrown away go before each of them and after the
// last: whoever has no password sees no more than where the packet ends.
// Which way it is uneven, how much is strewn and how long the packet is are
// drawn for each connection.

// FirstUneven is what the second form is called in a way's options, which
// say what goes first.
const FirstUneven = "uneven"

const (
	// seedSize is an XChaCha20 nonce's.
	seedSize = chacha20.NonceSizeX
	// ownLeast and ownMost are between how many of the first form's bytes
	// the packet holds. A client's first piece has more than the least: the
	// nonce, the clock, the proof, the piece's head and what it carries.
	ownLeast = 40
	ownMost  = 700
	// strewnMost is the most bytes strewn in one place.
	strewnMost = 8
	// few and many are what the bits set in a byte, on average, are fewer
	// than, or more than: in the packet, and in as much of it as goes first
	// where a network's segments are short, from segmentLeast on.
	few, many    = 3.25, 4.75
	segmentLeast = 200
)

// places says where, in a first packet that begins with seed, the bytes of
// the first form's are, and how long the packet is.
func places(password string, seed []byte) (at []int, size int) {
	key := sha256.Sum256(append([]byte("novra/scramble uneven "), password...))
	stream, err := chacha20.NewUnauthenticatedCipher(key[:], seed)
	if err != nil {
		panic(err) // the key and seed sizes are fixed
	}
	var some [256]byte
	left := some[:0]
	next := func() int {
		if len(left) == 0 {
			clear(some[:])
			stream.XORKeyStream(some[:], some[:])
			left = some[:]
		}
		b := left[0]
		left = left[1:]
		return int(b)
	}
	own := ownLeast + (next()<<8|next())%(ownMost-ownLeast+1)
	// Of 256, how often one more is strewn in a place: 0.42 to 0.62.
	more := 107 + next()%53
	strewn := func() (n int) {
		for n < strewnMost && next() < more {
			n++
		}
		return n
	}
	size = seedSize
	at = make([]int, own)
	for i := range at {
		size += strewn()
		at[i] = size
		size++
	}
	return at, size + strewn()
}

// uneven reports whether b has few of its bits set, or many, and so has as
// much of it as a short segment holds.
func uneven(b []byte) bool {
	set := 0
	for i, x := range b {
		set += bits.OnesCount8(x)
		n := i + 1
		if n < segmentLeast && n < len(b) {
			continue
		}
		if d := float64(set) / float64(n); d > few && d < many {
			return false
		}
	}
	return true
}

// Uneven is the client's end of a connection in the second form.
func Uneven(conn net.Conn, password string) *Conn {
	var seed [32]byte
	rand.Read(seed[:])
	return Client(&sower{Conn: conn, password: password, rng: mrand.New(mrand.NewChaCha8(seed))}, password)
}

// sower is what a client in the second form writes to: the first form's
// stream, of which it strews among the first bytes.
type sower struct {
	net.Conn
	password string
	rng      *mrand.Rand
	sown     bool
}

func (s *sower) Write(p []byte) (int, error) {
	if s.sown {
		return s.Conn.Write(p)
	}
	s.sown = true
	packet, own := s.sow(p)
	if _, err := s.Conn.Write(packet); err != nil {
		return 0, err
	}
	if own == len(p) {
		return own, nil
	}
	// What the packet has no room for is the next one.
	n, err := s.Conn.Write(p[own:])
	return own + n, err
}

// sow makes the first packet of p, the client's first piece, and says how
// many of its bytes are in it.
func (s *sower) sow(p []byte) (packet []byte, own int) {
	b := make([]byte, 0, pieceMost)
	for {
		// The odds of a bit of what is strewn being set.
		odds := 0.14 + 0.12*s.rng.Float64()
		if s.rng.IntN(2) == 0 {
			odds = 1 - odds
		}
		b = s.strew(b[:0], seedSize, odds)
		at, size := places(s.password, b)
		if len(at) > len(p) || size > pieceMost {
			continue // drawn again
		}
		for i, place := range at {
			b = append(s.strew(b, place, odds), p[i])
		}
		if b = s.strew(b, size, odds); uneven(b) {
			return b, len(at)
		}
	}
}

// strew makes b as long as size, with bytes whose bits are set with odds.
func (s *sower) strew(b []byte, size int, odds float64) []byte {
	for len(b) < size {
		var x byte
		for range 8 {
			x <<= 1
			if s.rng.Float64() < odds {
				x |= 1
			}
		}
		b = append(b, x)
	}
	return b
}

// either is what a server reads a client's stream from: the first form's,
// whichever form it comes in.
type either struct {
	net.Conn
	password string
	// opens tells a stream of the first form by its first bytes.
	opens  func(first []byte) bool
	looked bool
	left   []byte // read, and not taken yet
}

func (e *either) Read(p []byte) (int, error) {
	if !e.looked {
		e.looked = true
		if err := e.look(); err != nil {
			return 0, err
		}
	}
	if len(e.left) > 0 {
		n := copy(p, e.left)
		if e.left = e.left[n:]; len(e.left) == 0 {
			e.left = nil
		}
		return n, nil
	}
	return e.Conn.Read(p)
}

// look reads the first bytes, and where they do not begin the first form's
// stream, the rest of the second's first packet: what of it is the first
// form's is left to be read. From one who holds no password it is not, and
// is found so as any other.
func (e *either) look() error {
	b := make([]byte, nonceSize+clockSize+proofSize, pieceMost)
	if _, err := io.ReadFull(e.Conn, b); err != nil {
		return err
	}
	e.left = b
	if e.opens(b) {
		return nil
	}
	at, size := places(e.password, b[:seedSize])
	if size > pieceMost {
		return nil // no client makes one so long
	}
	n := len(b)
	b = b[:size]
	if _, err := io.ReadFull(e.Conn, b[n:]); err != nil {
		return nil // nor is one that ends before
	}
	for i, place := range at {
		b[i] = b[place]
	}
	e.left = b[:len(at)]
	return nil
}

// opens reports whether first, the first bytes of a connection, are those
// of a client's in the first form: whether the proof is a holder's of the
// password.
func (c *Conn) opens(first []byte) bool {
	var b [clockSize + proofSize]byte
	c.cipher(first[:nonceSize]).XORKeyStream(b[:], first[nonceSize:])
	return hmac.Equal(b[clockSize:], c.proof(first[:nonceSize], b[:clockSize]))
}
