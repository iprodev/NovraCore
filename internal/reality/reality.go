// SPDX-License-Identifier: AGPL-3.0-or-later

// Package reality is what the two ends of the reality way share: how a
// client marks its TLS ClientHello as a Novra client's without changing its
// shape, how the server tells it, and how the client tells the server's
// certificate from anyone else's.
//
// The client's ClientHello is a browser's, for the name of a real site.
// Its session ID, 32 random-looking bytes in every browser's hello, holds
// instead a sealed note: a version, the time, and random bytes, sealed with
// AES-GCM under a key both ends derive from the client's X25519 key share
// and the server's static key (the server's Noise key), with the rest of
// the hello as additional data. Only the server can open it. A hello that
// does not open, or opens with a time too far off, or was seen before, is
// not a client's: the server hands the connection, with what it read, to
// the real site, which answers as itself. A hello that opens is answered
// by the server, with a certificate whose serial number is a MAC of its key
// under the same derived key, which the client checks before it sends
// anything.
package reality

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	// Version is the version of the note in the session ID.
	Version = 1
	// sessionIDOffset is where a ClientHello's session ID begins in the
	// handshake message: type (1), length (3), version (2), random (32),
	// the session ID's length (1).
	sessionIDOffset = 39
	// SessionIDSize is the size of the session ID the note fills.
	SessionIDSize = 32
	noteSize      = 16
)

// TLS's named groups whose key shares hold an X25519 key.
const (
	GroupX25519         = 0x001d
	GroupX25519MLKEM768 = 0x11ec
	mlkem768KeySize     = 1184
)

// AuthKey derives the key a note is sealed with, from the X25519 secret the
// two ends share and the hello's random.
func AuthKey(shared, random []byte) ([]byte, error) {
	if len(random) != 32 {
		return nil, errors.New("reality: a random of other than 32 bytes")
	}
	return hkdf.Key(sha256.New, shared, random[:20], "novra/reality", 32)
}

func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// withoutSessionID returns a copy of a hello's handshake message with its
// session ID zeroed: what the note is sealed over.
func withoutSessionID(raw []byte) ([]byte, error) {
	if len(raw) < sessionIDOffset+SessionIDSize || raw[0] != 1 || raw[sessionIDOffset-1] != SessionIDSize {
		return nil, errors.New("reality: the hello has no session ID of 32 bytes")
	}
	out := append([]byte(nil), raw...)
	clear(out[sessionIDOffset : sessionIDOffset+SessionIDSize])
	return out, nil
}

// Seal writes the note into the session ID of a hello's handshake message,
// in place. raw must hold a 32-byte session ID; random is the hello's.
func Seal(raw, random, key []byte, now time.Time) error {
	aad, err := withoutSessionID(raw)
	if err != nil {
		return err
	}
	g, err := aead(key)
	if err != nil {
		return err
	}
	note := make([]byte, noteSize)
	note[0] = Version
	binary.BigEndian.PutUint32(note[4:], uint32(now.Unix()))
	rand.Read(note[8:])
	sealed := g.Seal(nil, random[20:32], note, aad)
	copy(raw[sessionIDOffset:], sealed)
	return nil
}

// Open opens the note in a hello's session ID, and returns the time it
// holds.
func Open(raw, random, key []byte) (time.Time, error) {
	aad, err := withoutSessionID(raw)
	if err != nil {
		return time.Time{}, err
	}
	g, err := aead(key)
	if err != nil {
		return time.Time{}, err
	}
	note, err := g.Open(nil, random[20:32], raw[sessionIDOffset:sessionIDOffset+SessionIDSize], aad)
	if err != nil {
		return time.Time{}, errors.New("reality: the session ID holds no note of ours")
	}
	if note[0] != Version {
		return time.Time{}, fmt.Errorf("reality: a note of version %d", note[0])
	}
	return time.Unix(int64(binary.BigEndian.Uint32(note[4:])), 0), nil
}

// CertSerial is the serial number of the certificate the server answers a
// client with: a MAC of the certificate's key, so that the client knows the
// server is the one whose key it has.
func CertSerial(key, spki []byte) *big.Int {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("novra/reality certificate"))
	m.Write(spki)
	sum := m.Sum(nil)[:16]
	sum[0] &= 0x7f
	sum[0] |= 0x40 // never zero, and always as long
	return new(big.Int).SetBytes(sum)
}

// A Hello is what the server reads of a ClientHello.
type Hello struct {
	// Raw is the handshake message, from its type on.
	Raw        []byte
	Random     []byte
	SessionID  []byte
	ServerName string
	// KeyShares are the clients' key shares, by named group.
	KeyShares map[uint16][]byte
}

// X25519Shares returns the X25519 keys among a hello's shares: that of the
// X25519 group, then that inside the hybrid with ML-KEM.
func (h *Hello) X25519Shares() [][]byte {
	var out [][]byte
	if k := h.KeyShares[GroupX25519]; len(k) == 32 {
		out = append(out, k)
	}
	if k := h.KeyShares[GroupX25519MLKEM768]; len(k) == mlkem768KeySize+32 {
		out = append(out, k[mlkem768KeySize:])
	}
	return out
}

// maxHello bounds the ClientHello read; a post-quantum one is under 2 kB.
const maxHello = 16 << 10

// ErrNotTLS is what ReadHello says of a connection that does not begin
// with a TLS ClientHello.
var ErrNotTLS = errors.New("reality: not a TLS ClientHello")

// ReadHello reads TLS records from r until a whole ClientHello is in, and
// returns every byte it read, to be handed on as it came, and the hello.
// What was read is returned with an error too.
func ReadHello(r io.Reader) ([]byte, *Hello, error) {
	var read, msg []byte
	header := make([]byte, 5)
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			return append(read, header...), nil, err
		}
		read = append(read, header...)
		if header[0] != 22 || header[1] != 3 {
			return read, nil, ErrNotTLS
		}
		size := int(binary.BigEndian.Uint16(header[3:]))
		if size == 0 || size > 1<<14+256 || len(read)+size > maxHello {
			return read, nil, ErrNotTLS
		}
		body := make([]byte, size)
		n, err := io.ReadFull(r, body)
		read = append(read, body[:n]...)
		if err != nil {
			return read, nil, err
		}
		msg = append(msg, body...)
		if len(msg) >= 4 {
			if msg[0] != 1 {
				return read, nil, ErrNotTLS
			}
			want := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
			if want > maxHello {
				return read, nil, ErrNotTLS
			}
			if len(msg) >= want {
				h, err := ParseHello(msg[:want])
				return read, h, err
			}
		}
	}
}

// ParseHello reads a ClientHello's handshake message.
func ParseHello(raw []byte) (*Hello, error) {
	s := &reader{b: raw}
	if typ, _ := s.u8(); typ != 1 {
		return nil, ErrNotTLS
	}
	s.skip(3) // length
	s.skip(2) // legacy version
	h := &Hello{Raw: raw, KeyShares: map[uint16][]byte{}}
	h.Random = s.bytes(32)
	h.SessionID = s.vec8()
	s.vec16() // cipher suites
	s.vec8()  // compression methods
	exts := &reader{b: s.vec16()}
	if s.bad {
		return nil, ErrNotTLS
	}
	for len(exts.b) > 0 && !exts.bad {
		typ, _ := exts.u16()
		body := &reader{b: exts.vec16()}
		switch typ {
		case 0: // server_name
			list := &reader{b: body.vec16()}
			for len(list.b) > 0 && !list.bad {
				kind, _ := list.u8()
				name := list.vec16()
				if kind == 0 && h.ServerName == "" {
					h.ServerName = string(name)
				}
			}
		case 51: // key_share
			list := &reader{b: body.vec16()}
			for len(list.b) > 0 && !list.bad {
				group, _ := list.u16()
				key := list.vec16()
				if _, seen := h.KeyShares[group]; !seen && !list.bad {
					h.KeyShares[group] = key
				}
			}
		}
	}
	if exts.bad || len(h.Random) != 32 {
		return nil, ErrNotTLS
	}
	return h, nil
}

// reader reads the fields of a TLS message; once a read goes past the end,
// bad is set and every read after gives nothing.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) bytes(n int) []byte {
	if r.bad || n > len(r.b) {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) skip(n int) { r.bytes(n) }

func (r *reader) u8() (byte, bool) {
	b := r.bytes(1)
	if b == nil {
		return 0, false
	}
	return b[0], true
}

func (r *reader) u16() (uint16, bool) {
	b := r.bytes(2)
	if b == nil {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}

func (r *reader) vec8() []byte {
	n, ok := r.u8()
	if !ok {
		return nil
	}
	return r.bytes(int(n))
}

func (r *reader) vec16() []byte {
	n, ok := r.u16()
	if !ok {
		return nil
	}
	return r.bytes(int(n))
}

// SealHello builds the hello of conn, a browser's handshake not yet begun,
// and seals the note into it for the server's key. It returns the key the
// note was sealed with, which the server's certificate is checked by.
func SealHello(conn *utls.UConn, server *ecdh.PublicKey, now time.Time) ([]byte, error) {
	if err := conn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}
	hello := conn.HandshakeState.Hello
	shares := conn.HandshakeState.State13.KeyShareKeys
	var priv *ecdh.PrivateKey
	if shares != nil {
		priv = shares.Ecdhe
		if priv == nil {
			priv = shares.MlkemEcdhe
		}
	}
	if priv == nil {
		return nil, errors.New("reality: the hello has no X25519 key share")
	}
	shared, err := priv.ECDH(server)
	if err != nil {
		return nil, fmt.Errorf("reality: %w", err)
	}
	key, err := AuthKey(shared, hello.Random)
	if err != nil {
		return nil, err
	}
	if err := Seal(hello.Raw, hello.Random, key, now); err != nil {
		return nil, err
	}
	// The field as well as the bytes, so that what is sent is the same
	// whichever of the two is written out.
	hello.SessionId = append(hello.SessionId[:0], hello.Raw[sessionIDOffset:sessionIDOffset+SessionIDSize]...)
	return key, nil
}
