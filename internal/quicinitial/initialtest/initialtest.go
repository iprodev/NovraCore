// SPDX-License-Identifier: AGPL-3.0-or-later

// Package initialtest makes what a client sends first over QUIC, for tests of what
// reads it.
package initialtest

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"

	"github.com/iprodev/novracore/internal/quicinitial"
)

// Hello returns a ClientHello for name as Go's TLS makes it for QUIC. With a
// post-quantum key share it is larger than a packet, as a browser's.
func Hello(name string, postQuantum bool) []byte {
	groups := []tls.CurveID{tls.X25519, tls.CurveP256}
	if postQuantum {
		groups = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
	}
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: name, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13, CurvePreferences: groups,
	}})
	defer q.Close()
	q.SetTransportParameters([]byte{0x01, 0x04, 0x80, 0x00, 0x75, 0x30})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Start(ctx); err != nil {
		panic(err)
	}
	var hello []byte
	for {
		e := q.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			return hello
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			hello = append(hello, e.Data...)
		}
	}
}

// Crypto returns a CRYPTO frame.
func Crypto(offset int, data []byte) []byte {
	b := binary.BigEndian.AppendUint32([]byte{0x06}, uint32(offset)|0x80000000)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data))|0x4000)
	return append(b, data...)
}

// A Client numbers and seals the packets of one connection.
type Client struct {
	Version uint32
	DCID    []byte
	Token   []byte
	number  uint32
}

// Initial returns a datagram of an Initial packet with these frames, and with PADDING
// after them up to size bytes, but no PADDING for 0.
func (c *Client) Initial(size int, frames ...[]byte) []byte {
	kind := byte(0)
	if c.Version == quicinitial.Version2 {
		kind = 1
	}
	header := binary.BigEndian.AppendUint32([]byte{0xc0 | kind<<4 | 1}, c.Version)
	header = append(append(header, byte(len(c.DCID))), c.DCID...)
	header = append(header, 4, 1, 2, 3, 4) // its own connection ID
	header = binary.BigEndian.AppendUint16(header, uint16(len(c.Token))|0x4000)
	header = append(header, c.Token...)
	var payload []byte
	for _, f := range frames {
		payload = append(payload, f...)
	}
	const numbered, tag = 2, 16
	if pad := size - len(header) - 2 - numbered - len(payload) - tag; pad > 0 {
		payload = append(payload, make([]byte, pad)...)
	}
	header = binary.BigEndian.AppendUint16(header, uint16(numbered+len(payload)+tag)|0x4000)
	at := len(header)
	header = binary.BigEndian.AppendUint16(header, uint16(c.number))

	key, iv, hp, err := quicinitial.ClientKeys(c.Version, c.DCID)
	if err != nil {
		panic(err)
	}
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	nonce := append([]byte(nil), iv...)
	nonce[10] ^= byte(c.number >> 8)
	nonce[11] ^= byte(c.number)
	c.number++
	d := aead.Seal(append([]byte(nil), header...), nonce, payload, header)
	hide, _ := aes.NewCipher(hp)
	var mask [16]byte
	hide.Encrypt(mask[:], d[at+4:at+4+16])
	d[0] ^= mask[0] & 0x0f
	d[at] ^= mask[1]
	d[at+1] ^= mask[2]
	return d
}

// ZeroRTT returns a datagram, or a packet to go after an Initial one in the same, such as a
// client sends with data before it heard from the server: no more than its header can be read.
func (c *Client) ZeroRTT(size int) []byte {
	kind := byte(1)
	if c.Version == quicinitial.Version2 {
		kind = 2
	}
	d := binary.BigEndian.AppendUint32([]byte{0xc0 | kind<<4 | 1}, c.Version)
	d = append(append(d, byte(len(c.DCID))), c.DCID...)
	d = append(d, 4, 1, 2, 3, 4)
	d = binary.BigEndian.AppendUint16(d, uint16(size-len(d)-2)|0x4000)
	for i := len(d); i < size; i++ {
		d = append(d, byte(i*7))
	}
	return d
}
