// SPDX-License-Identifier: AGPL-3.0-or-later

package noise

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"runtime"
	"sync"

	"github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/sys/cpu"
)

// FastAES reports whether this machine's processor does AES-GCM itself. It is two and a half
// times as quick as ChaCha20-Poly1305 there, on a server and on a phone alike; without that it
// takes many times as long, and in a time that depends on what is sealed. So a channel goes by
// it only where both ends have it (AES).
func FastAES() bool {
	switch runtime.GOARCH {
	case "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	}
	return false
}

// box seals the messages of one direction of a channel, or opens them: with the key the
// handshake made for it, and their number.
type box struct {
	cipher.AEAD
	n     uint64
	nonce [chacha20poly1305.NonceSize]byte
	aes   bool
}

// newBox is what the direction of s goes on with: as Noise has it for either cipher.
func newBox(s *noise.CipherState, byAES bool) *box {
	key := s.UnsafeKey()
	if !byAES {
		c, err := chacha20poly1305.New(key[:])
		if err != nil {
			panic(err) // the key's size is fixed
		}
		return &box{AEAD: c}
	}
	b, err := aes.NewCipher(key[:])
	if err != nil {
		panic(err)
	}
	c, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return &box{AEAD: c, aes: true}
}

var errUsedUp = errors.New("noise: the channel has carried as many messages as it may")

// next is the next message's nonce.
func (b *box) next() ([]byte, error) {
	if b.n == math.MaxUint64 {
		return nil, errUsedUp
	}
	if b.aes {
		binary.BigEndian.PutUint64(b.nonce[4:], b.n)
	} else {
		binary.LittleEndian.PutUint64(b.nonce[4:], b.n)
	}
	b.n++
	return b.nonce[:], nil
}

const (
	// waitSize is what a channel waits with for what comes: room for a few of the small
	// messages that tell of others, and all it holds as long as nothing comes.
	waitSize = 512
	// readSize is the most that is read at once, into a buffer that is borrowed for as long
	// as something of it is not used.
	readSize = 32 << 10
	// smallWrite is what the writes that only tell of others fit in once they are sealed,
	// largeWrite what any other does.
	smallWrite = 2 << 10
	largeWrite = 72 << 10
)

var (
	readBuffers = sync.Pool{New: func() any { return new([readSize]byte) }}
	smallWrites = sync.Pool{New: func() any { b := make([]byte, 0, smallWrite); return &b }}
	largeWrites = sync.Pool{New: func() any { b := make([]byte, 0, largeWrite); return &b }}
)

// messages reads a stream's messages: with each, as many that came right behind it as there
// is room for.
type messages struct {
	r        io.Reader
	at, end  int // what came and is not used yet, in buf
	buf      []byte
	borrowed *[readSize]byte
	wait     [waitSize]byte
	err      error // that came with the last of it, and is not told yet
}

// next returns the next message, which is the caller's to change until it asks again.
func (m *messages) next() ([]byte, error) {
	if m.at == m.end {
		m.rest()
	}
	for {
		need := 2
		if m.end-m.at >= 2 {
			need += int(binary.BigEndian.Uint16(m.buf[m.at:]))
			if m.end-m.at >= need {
				msg := m.buf[m.at+2 : m.at+need : m.at+need]
				m.at += need
				return msg, nil
			}
		}
		if err := m.err; err != nil {
			m.err = nil
			if m.end > m.at && errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		m.room(need)
		var n int
		n, m.err = m.r.Read(m.buf[m.end:])
		m.end += n
	}
}

// rest gives back what was borrowed: nothing of it is wanted any more.
func (m *messages) rest() {
	m.at, m.end, m.buf = 0, 0, m.wait[:]
	if m.borrowed != nil {
		readBuffers.Put(m.borrowed)
		m.borrowed = nil
	}
}

// room makes room for a message of need bytes in all, of which some may be there.
func (m *messages) room(need int) {
	if m.at+need <= len(m.buf) && m.end < len(m.buf) {
		return
	}
	there := m.buf[m.at:m.end]
	switch {
	case need <= len(m.buf):
		copy(m.buf, there)
	case need <= readSize:
		b := readBuffers.Get().(*[readSize]byte)
		copy(b[:], there)
		m.borrowed, m.buf = b, b[:]
	default: // longer than any that is sent today
		b := make([]byte, need)
		copy(b, there)
		m.rest()
		m.buf = b
	}
	m.at, m.end = 0, len(there)
}
