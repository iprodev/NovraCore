// SPDX-License-Identifier: AGPL-3.0-or-later

package warp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
)

// NoiseQUIC makes the first datagram of noise the first packet of a QUIC
// connection: a real QUIC version 1 Initial packet (RFC 9000, 9001) that
// carries a TLS ClientHello for a common name, protected as QUIC protects
// it, which a censor that reads QUIC's first packet decrypts and reads as
// such. Nothing follows it: the endpoint, which is no QUIC server, drops
// it.
const NoiseQUIC = "quic"

// quicV1Salt is QUIC version 1's initial salt (RFC 9001, 5.2).
var quicV1Salt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}

// quicInitialKeys returns the client's Initial packet protection keys for
// a destination connection ID (RFC 9001, 5.2): the AEAD key, the IV and
// the header protection key.
func quicInitialKeys(dcid []byte) (key, iv, hp []byte, err error) {
	initial, err := hkdf.Extract(sha256.New, dcid, quicV1Salt)
	if err != nil {
		return nil, nil, nil, err
	}
	client, err := expandLabel(initial, "client in", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	if key, err = expandLabel(client, "quic key", 16); err != nil {
		return nil, nil, nil, err
	}
	if iv, err = expandLabel(client, "quic iv", 12); err != nil {
		return nil, nil, nil, err
	}
	hp, err = expandLabel(client, "quic hp", 16)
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

// quicClientHello returns the ClientHello Go's QUIC client sends for name,
// from a connection whose source connection ID is scid.
func quicClientHello(name string, scid []byte) ([]byte, error) {
	// Classic key shares only: with a post-quantum one the ClientHello
	// does not fit in one packet of 1200 bytes, and a QUIC client then
	// sends it in two, which a single datagram of noise cannot be.
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: name, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}})
	// The transport parameters a browser sends first: an idle timeout,
	// the largest UDP payload, data and stream limits, and the source
	// connection ID, which every client must send.
	params := []byte{
		0x01, 0x04, 0x80, 0x00, 0x75, 0x30, // max_idle_timeout 30000
		0x03, 0x02, 0x45, 0xc0, // max_udp_payload_size 1472
		0x04, 0x04, 0x80, 0xf0, 0x00, 0x00, // initial_max_data
		0x05, 0x04, 0x80, 0x60, 0x00, 0x00, // initial_max_stream_data_bidi_local
		0x06, 0x04, 0x80, 0x60, 0x00, 0x00, // initial_max_stream_data_bidi_remote
		0x07, 0x04, 0x80, 0x60, 0x00, 0x00, // initial_max_stream_data_uni
		0x08, 0x02, 0x40, 0x64, // initial_max_streams_bidi 100
		0x09, 0x02, 0x40, 0x64, // initial_max_streams_uni 100
		0x0e, 0x01, 0x04, // active_connection_id_limit 4
	}
	params = append(params, 0x0f, byte(len(scid))) // initial_source_connection_id
	params = append(params, scid...)
	q.SetTransportParameters(params)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := q.Start(ctx); err != nil {
		return nil, err
	}
	defer q.Close()
	for {
		e := q.NextEvent()
		switch e.Kind {
		case tls.QUICNoEvent:
			return nil, errors.New("warp: no ClientHello came")
		case tls.QUICWriteData:
			if e.Level == tls.QUICEncryptionLevelInitial {
				return append([]byte(nil), e.Data...), nil
			}
		}
	}
}

// quicInitial returns a QUIC version 1 Initial packet from a client,
// padded to 1200 bytes, that carries a ClientHello for name.
func quicInitial(name string) ([]byte, error) {
	dcid, scid := make([]byte, 8), make([]byte, 8)
	rand.Read(dcid)
	rand.Read(scid)
	hello, err := quicClientHello(name, scid)
	if err != nil {
		return nil, err
	}
	key, iv, hp, err := quicInitialKeys(dcid)
	if err != nil {
		return nil, err
	}

	// The frames: CRYPTO at offset 0 with the ClientHello, then PADDING.
	var payload []byte
	payload = append(payload, 0x06, 0x00)
	payload = appendVarint(payload, uint64(len(hello)))
	payload = append(payload, hello...)

	const pnLen = 4
	header := []byte{0xc0 | (pnLen - 1), 0, 0, 0, 1} // Initial, version 1
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, byte(len(scid)))
	header = append(header, scid...)
	header = append(header, 0) // no token
	// The packet is 1200 bytes at least, as a client's first must be.
	headerLen := len(header) + 2 + pnLen
	if pad := 1200 - headerLen - len(payload) - 16; pad > 0 {
		payload = append(payload, make([]byte, pad)...)
	}
	header = binary.BigEndian.AppendUint16(header, 0x4000|uint16(pnLen+len(payload)+16))
	pnOffset := len(header)
	header = append(header, 0, 0, 0, 0) // packet number 0

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// The nonce is the IV with the packet number, 0, in its last bytes.
	packet := aead.Seal(header, iv, payload, header)

	// Header protection (RFC 9001, 5.4): a mask from a sample of the
	// ciphertext hides the packet number and the low bits of the first
	// byte.
	hpBlock, err := aes.NewCipher(hp)
	if err != nil {
		return nil, err
	}
	sample := packet[pnOffset+4 : pnOffset+4+16]
	mask := make([]byte, 16)
	hpBlock.Encrypt(mask, sample)
	packet[0] ^= mask[0] & 0x0f
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[1+i]
	}
	return packet, nil
}

// appendVarint appends v as a QUIC variable-length integer.
func appendVarint(b []byte, v uint64) []byte {
	switch {
	case v < 1<<6:
		return append(b, byte(v))
	case v < 1<<14:
		return binary.BigEndian.AppendUint16(b, uint16(v)|0x4000)
	case v < 1<<30:
		return binary.BigEndian.AppendUint32(b, uint32(v)|0x80000000)
	}
	return binary.BigEndian.AppendUint64(b, v|0xc000000000000000)
}
