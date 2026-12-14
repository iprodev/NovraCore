// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	mrand "math/rand/v2"

	"github.com/pion/dtls/v3/pkg/protocol/extension"
	"github.com/pion/dtls/v3/pkg/protocol/handshake"
)

// rawExtension is a hello extension as bytes.
type rawExtension struct {
	kind extension.TypeValue
	data []byte
}

func (e *rawExtension) TypeValue() extension.TypeValue { return e.kind }

func (e *rawExtension) Marshal() ([]byte, error) {
	out := make([]byte, 4, 4+len(e.data))
	binary.BigEndian.PutUint16(out, uint16(e.kind))
	binary.BigEndian.PutUint16(out[2:], uint16(len(e.data)))
	return append(out, e.data...), nil
}

func (e *rawExtension) Unmarshal(b []byte) error {
	e.data = append([]byte(nil), b...)
	return nil
}

// chromeSuites are the cipher suites Chrome's DTLS hello offers, in its
// order: DTLS 1.3's, then 1.2's.
var chromeSuites = []uint16{
	0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009c, 0x002f, 0x0035,
}

// chromeHello makes a connection's ClientHello as Chrome's (158): its
// suites, and its extensions in an order of their own, as Chrome mixes
// them, with a post-quantum key share and an X25519 one. Asked again (the
// hello that carries the server's cookie), it gives the same.
func chromeHello() func(handshake.MessageClientHello) handshake.Message {
	exts := []extension.Extension{
		&rawExtension{0x002d, []byte{1, 1}},                                                          // psk_key_exchange_modes: psk_dhe_ke
		&rawExtension{0x000a, []byte{0, 8, 0x11, 0xec, 0, 0x1d, 0, 0x17, 0, 0x18}},                   // supported_groups
		&rawExtension{0x0033, keyShares()},                                                           // key_share
		&rawExtension{0x000e, []byte{0, 6, 0, 1, 0, 8, 0, 7, 0}},                                     // use_srtp
		&rawExtension{0x0017, nil},                                                                   // extended_master_secret
		&rawExtension{0x002b, []byte{4, 0xfe, 0xfc, 0xfe, 0xfd}},                                     // supported_versions: DTLS 1.3, 1.2
		&rawExtension{0x000b, []byte{1, 0}},                                                          // ec_point_formats
		&rawExtension{0xff01, []byte{0}},                                                             // renegotiation_info
		&rawExtension{0x000d, []byte{0, 0x12, 4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1}}, // signature_algorithms
	}
	mrand.Shuffle(len(exts), func(i, j int) { exts[i], exts[j] = exts[j], exts[i] })
	return func(h handshake.MessageClientHello) handshake.Message {
		h.SessionID = []byte{}
		h.CipherSuiteIDs = chromeSuites
		h.Extensions = exts
		return &h
	}
}

// keyShares are a key_share extension's: X25519MLKEM768, then X25519.
func keyShares() []byte {
	var hybrid []byte
	if dk, err := mlkem.GenerateKey768(); err == nil {
		hybrid = dk.EncapsulationKey().Bytes()
	}
	x1, _ := ecdh.X25519().GenerateKey(rand.Reader)
	x2, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hybrid = append(hybrid, x1.PublicKey().Bytes()...)
	plain := x2.PublicKey().Bytes()
	out := make([]byte, 2, 2+4+len(hybrid)+4+len(plain))
	out = binary.BigEndian.AppendUint16(out, 0x11ec)
	out = binary.BigEndian.AppendUint16(out, uint16(len(hybrid)))
	out = append(out, hybrid...)
	out = binary.BigEndian.AppendUint16(out, 0x001d)
	out = binary.BigEndian.AppendUint16(out, uint16(len(plain)))
	out = append(out, plain...)
	binary.BigEndian.PutUint16(out, uint16(len(out)-2))
	return out
}
