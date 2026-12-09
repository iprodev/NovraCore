// SPDX-License-Identifier: AGPL-3.0-or-later

// Package noise secures a byte stream with the Noise protocol
// Noise_NK_25519_ChaChaPoly_BLAKE2s. The client knows the server's static
// public key in advance, so only a client holding that key can complete a
// handshake, and the server is authenticated.
//
// Every Noise message travels with a two-byte big-endian length prefix.
// With the dnstt prologue the framing is identical to dnstt's, so Novra can
// talk to stock dnstt servers.
package noise

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/flynn/noise"
)

// KeySize is the size of private and public keys.
const KeySize = 32

// Prologues bind a handshake to a protocol; both ends must use the same one.
const (
	PrologueNovra = "novra/1"
	PrologueDnstt = "dnstt 2020-04-13"
)

// maxPlaintext is the largest plaintext per Noise message. Messages are
// limited to 65535 bytes; dnstt uses this same chunk size.
const maxPlaintext = 4096

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// ErrBadKey is returned for keys that are not 32 bytes of hex.
var ErrBadKey = errors.New("noise: key must be 64 hexadecimal characters")

// GenerateKey returns a new private key and its public key.
func GenerateKey() (private, public []byte, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return k.Bytes(), k.PublicKey().Bytes(), nil
}

// PublicKey returns the public key for a private key.
func PublicKey(private []byte) ([]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, ErrBadKey
	}
	return k.PublicKey().Bytes(), nil
}

// ParseKey decodes a key written by FormatKey.
func ParseKey(s string) ([]byte, error) {
	k, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(k) != KeySize {
		return nil, ErrBadKey
	}
	return k, nil
}

// FormatKey encodes a key as lowercase hex.
func FormatKey(k []byte) string { return hex.EncodeToString(k) }

// Conn is an established Noise channel over a byte stream.
type Conn struct {
	rw   io.ReadWriteCloser
	send *noise.CipherState
	recv *noise.CipherState

	rmu     sync.Mutex
	pending []byte // decrypted bytes not yet returned by Read

	wmu sync.Mutex
}

// Client runs the initiator side of the handshake over rw.
func Client(rw io.ReadWriteCloser, serverPublic []byte, prologue string) (*Conn, error) {
	if len(serverPublic) != KeySize {
		return nil, ErrBadKey
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: cipherSuite,
		Pattern:     noise.HandshakeNK,
		Initiator:   true,
		Prologue:    []byte(prologue),
		PeerStatic:  serverPublic,
	})
	if err != nil {
		return nil, err
	}
	msg, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(rw, msg); err != nil {
		return nil, err
	}
	msg, err = readFrame(rw)
	if err != nil {
		return nil, err
	}
	payload, toServer, toClient, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, fmt.Errorf("noise: handshake: %w", err)
	}
	if len(payload) != 0 {
		return nil, errors.New("noise: unexpected handshake payload")
	}
	return &Conn{rw: rw, send: toServer, recv: toClient}, nil
}

// Server runs the responder side of the handshake over rw.
func Server(rw io.ReadWriteCloser, private []byte, prologue string) (*Conn, error) {
	public, err := PublicKey(private)
	if err != nil {
		return nil, err
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeNK,
		Initiator:     false,
		Prologue:      []byte(prologue),
		StaticKeypair: noise.DHKey{Private: private, Public: public},
	})
	if err != nil {
		return nil, err
	}
	msg, err := readFrame(rw)
	if err != nil {
		return nil, err
	}
	payload, _, _, err := hs.ReadMessage(nil, msg)
	if err != nil {
		return nil, fmt.Errorf("noise: handshake: %w", err)
	}
	if len(payload) != 0 {
		return nil, errors.New("noise: unexpected handshake payload")
	}
	msg, toServer, toClient, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(rw, msg); err != nil {
		return nil, err
	}
	return &Conn{rw: rw, send: toClient, recv: toServer}, nil
}

// Read returns decrypted bytes.
func (c *Conn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	for len(c.pending) == 0 {
		msg, err := readFrame(c.rw)
		if err != nil {
			return 0, err
		}
		c.pending, err = c.recv.Decrypt(msg[:0], nil, msg)
		if err != nil {
			return 0, fmt.Errorf("noise: %w", err)
		}
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// Write encrypts p in messages of at most maxPlaintext bytes.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	total := 0
	for len(p) > 0 {
		n := min(len(p), maxPlaintext)
		msg, err := c.send.Encrypt(nil, nil, p[:n])
		if err != nil {
			return total, err
		}
		if err := writeFrame(c.rw, msg); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

// Close closes the underlying stream.
func (c *Conn) Close() error { return c.rw.Close() }

func readFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(hdr[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return msg, nil
}

func writeFrame(w io.Writer, msg []byte) error {
	if len(msg) > 0xffff {
		return errors.New("noise: message too long")
	}
	frame := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(frame, uint16(len(msg)))
	copy(frame[2:], msg)
	_, err := w.Write(frame)
	return err
}
