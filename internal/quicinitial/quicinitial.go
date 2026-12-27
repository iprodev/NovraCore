// SPDX-License-Identifier: AGPL-3.0-or-later

// Package quicinitial opens the first packets a QUIC client sends, its Initial
// packets, and has the keys to make them. Their protection hides nothing from those
// on the way: the keys are made of the connection ID the client chose, which is in
// the packet itself (RFC 9001, 5.2; RFC 9369, 3.3).
package quicinitial

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// The versions of QUIC whose Initial packets are known: 1 (RFC 9000) and 2 (RFC 9369).
const (
	Version1 uint32 = 0x00000001
	Version2 uint32 = 0x6b3343cf
)

// The initial salts of both.
var (
	saltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	saltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}
)

// ErrVersion is returned for a version whose Initial packets are not known.
var ErrVersion = errors.New("quicinitial: not a version of QUIC that is known")

// ClientKeys returns what protects a client's Initial packets, for the destination
// connection ID of its first: the AEAD's key, its IV, and the header protection's key.
func ClientKeys(version uint32, dcid []byte) (key, iv, hp []byte, err error) {
	salt, label := saltV1, "quic "
	switch version {
	case Version1:
	case Version2:
		salt, label = saltV2, "quicv2 "
	default:
		return nil, nil, nil, ErrVersion
	}
	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return nil, nil, nil, err
	}
	client, err := expandLabel(initial, "client in", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	if key, err = expandLabel(client, label+"key", 16); err != nil {
		return nil, nil, nil, err
	}
	if iv, err = expandLabel(client, label+"iv", 12); err != nil {
		return nil, nil, nil, err
	}
	hp, err = expandLabel(client, label+"hp", 16)
	return key, iv, hp, err
}

// expandLabel is TLS 1.3's HKDF-Expand-Label with an empty context.
func expandLabel(secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), length)
}

// An Opener opens the Initial packets that a client sends before it heard from the
// server: all are protected with the keys of the first one's connection ID. The zero
// value is ready for the first.
type Opener struct {
	version uint32
	aead    cipher.AEAD
	hp      cipher.Block
	iv      [12]byte
	header  []byte
	plain   []byte
}

// Open opens the Initial packets in a datagram, and calls crypto with each piece of the
// TLS messages they carry and with where in them it belongs; the piece is good until
// crypto returns. It reports whether any packet could be opened. The datagram is left as
// it is.
func (o *Opener) Open(d []byte, crypto func(offset uint64, piece []byte)) (opened bool) {
	// A datagram may hold several packets, one after another (RFC 9000, 12.2).
	for {
		p, ok := parse(d)
		if !ok {
			return opened
		}
		if p.initial && o.unprotect(d[:p.end], p) {
			opened = true
			cryptoFrames(o.plain, crypto)
		}
		d = d[p.end:]
	}
}

// packet is where things are in a packet with a long header.
type packet struct {
	version uint32
	initial bool
	dcid    []byte
	number  int // where the packet number begins
	end     int
}

// parse reads the header of the packet a datagram begins with, as far as it is not
// protected; false if it is not one with a long header that says where it ends.
func parse(d []byte) (p packet, ok bool) {
	if len(d) < 7 || d[0]&0xc0 != 0xc0 {
		return p, false
	}
	p.version = binary.BigEndian.Uint32(d[1:])
	const initial, zeroRTT, handshake = 0, 1, 2
	kind := int(d[0] >> 4 & 3)
	switch p.version {
	case Version1:
	case Version2:
		kind = (kind + 3) % 4 // the types have moved on by one (RFC 9369, 3.2)
	default:
		return p, false
	}
	if kind != initial && kind != zeroRTT && kind != handshake {
		return p, false // Retry, which a client does not send
	}
	p.initial = kind == initial
	at := 5
	for i := range 2 { // the destination's connection ID, and the source's
		n := int(d[at])
		if at++; n > 20 || at+n >= len(d) {
			return p, false
		}
		if i == 0 {
			p.dcid = d[at : at+n]
		}
		at += n
	}
	if p.initial { // a token
		n, size := varint(d[at:])
		if size == 0 || n >= uint64(len(d)-at-size) {
			return p, false
		}
		at += size + int(n)
	}
	n, size := varint(d[at:])
	if size == 0 || n > uint64(len(d)-at-size) {
		return p, false
	}
	p.number = at + size
	p.end = p.number + int(n)
	return p, true
}

// unprotect takes the protection off a packet, and leaves what it carries in o.plain.
func (o *Opener) unprotect(d []byte, p packet) bool {
	if o.aead == nil {
		key, iv, hp, err := ClientKeys(p.version, p.dcid)
		if err != nil {
			return false
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return false
		}
		if o.hp, err = aes.NewCipher(hp); err != nil {
			return false
		}
		if o.aead, err = cipher.NewGCM(block); err != nil {
			return false
		}
		o.version = p.version
		copy(o.iv[:], iv)
	}
	// Header protection (RFC 9001, 5.4): a mask made from a sample of what is
	// encrypted, taken as if the packet number had four bytes, hides how many it
	// has, and them.
	const sample = 16
	if p.version != o.version || p.number+4+sample > len(d) {
		return false
	}
	var mask [sample]byte
	o.hp.Encrypt(mask[:], d[p.number+4:p.number+4+sample])
	o.header = append(o.header[:0], d[:p.number+4]...)
	o.header[0] ^= mask[0] & 0x0f
	size := int(o.header[0]&3) + 1
	header := o.header[:p.number+size]
	var number uint64
	for i := range size {
		header[p.number+i] ^= mask[1+i]
		number = number<<8 | uint64(header[p.number+i])
	}
	// So early the number is whole in as many bytes as it is given in.
	nonce := o.iv
	for i := range 8 {
		nonce[11-i] ^= byte(number >> (8 * i))
	}
	plain, err := o.aead.Open(o.plain[:0], nonce[:], d[p.number+size:], header)
	if err != nil {
		return false
	}
	o.plain = plain
	return true
}

// cryptoFrames calls crypto with the CRYPTO frames among a packet's (RFC 9000, 19).
func cryptoFrames(b []byte, crypto func(offset uint64, piece []byte)) {
	number := func() (uint64, bool) {
		n, size := varint(b)
		b = b[size:]
		return n, size > 0
	}
	for len(b) > 0 {
		kind := b[0]
		b = b[1:]
		switch kind {
		case 0x00: // PADDING, most often to the end
			b = bytes.TrimLeft(b, "\x00")
		case 0x01: // PING
		case 0x02, 0x03: // ACK, of what comes from the server
			_, ok1 := number()
			_, ok2 := number()
			ranges, ok3 := number()
			_, ok4 := number()
			if !ok1 || !ok2 || !ok3 || !ok4 || ranges > uint64(len(b)) {
				return
			}
			left := 2 * int(ranges)
			if kind == 0x03 {
				left += 3
			}
			for range left {
				if _, ok := number(); !ok {
					return
				}
			}
		case 0x06: // CRYPTO
			offset, ok1 := number()
			size, ok2 := number()
			if !ok1 || !ok2 || size > uint64(len(b)) {
				return
			}
			crypto(offset, b[:size])
			b = b[size:]
		default: // CONNECTION_CLOSE, or none that may be here
			return
		}
	}
}

// varint reads a variable-length integer (RFC 9000, 16), and says how many bytes it
// has: none where it is cut short.
func varint(b []byte) (v uint64, size int) {
	if len(b) == 0 {
		return 0, 0
	}
	size = 1 << (b[0] >> 6)
	if len(b) < size {
		return 0, 0
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:size] {
		v = v<<8 | uint64(c)
	}
	return v, size
}
