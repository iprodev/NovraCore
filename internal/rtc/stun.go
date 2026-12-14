// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"
	"net"
)

// STUN as ICE uses it (RFC 8489): messages, their attributes, and the two
// checks of them, MESSAGE-INTEGRITY and FINGERPRINT.

const (
	stunHeader      = 20
	stunMagicCookie = 0x2112A442
	stunFingerXOR   = 0x5354554e

	stunBindingRequest = 0x0001
	stunBindingSuccess = 0x0101

	attrUsername         = 0x0006
	attrMessageIntegrity = 0x0008
	attrXORMappedAddress = 0x0020
	attrFingerprint      = 0x8028
)

// IsSTUN says whether a packet is STUN, not DTLS (RFC 7983).
func IsSTUN(b []byte) bool {
	return len(b) >= stunHeader && b[0]&0xc0 == 0 &&
		binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie &&
		int(binary.BigEndian.Uint16(b[2:4]))+stunHeader <= len(b)
}

// stunAttr is an attribute of a message: its type, its value, and where
// its header starts in the message.
type stunAttr struct {
	kind uint16
	val  []byte
	at   int
}

// stunMessage is a message read.
type stunMessage struct {
	kind  uint16
	id    [12]byte
	attrs []stunAttr
	raw   []byte
}

// parseSTUN reads a message; false if it is not one, whole.
func parseSTUN(b []byte) (*stunMessage, bool) {
	if !IsSTUN(b) {
		return nil, false
	}
	n := stunHeader + int(binary.BigEndian.Uint16(b[2:4]))
	m := &stunMessage{kind: binary.BigEndian.Uint16(b[0:2]), raw: b[:n]}
	copy(m.id[:], b[8:20])
	for i := stunHeader; i < n; {
		if i+4 > n {
			return nil, false
		}
		kind, l := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		if i+4+l > n {
			return nil, false
		}
		m.attrs = append(m.attrs, stunAttr{kind: kind, val: b[i+4 : i+4+l], at: i})
		i += 4 + (l+3)&^3
	}
	return m, true
}

func (m *stunMessage) get(kind uint16) (stunAttr, bool) {
	for _, a := range m.attrs {
		if a.kind == kind {
			return a, true
		}
	}
	return stunAttr{}, false
}

// withLength is the message up to at, its header's length set to end
// after an attribute of n bytes there: what an integrity or a
// fingerprint is computed over.
func withLength(raw []byte, at, n int) []byte {
	b := append([]byte(nil), raw[:at]...)
	binary.BigEndian.PutUint16(b[2:4], uint16(at-stunHeader+4+n))
	return b
}

// integrityOK checks MESSAGE-INTEGRITY with key (short-term: the
// password).
func (m *stunMessage) integrityOK(key string) bool {
	a, ok := m.get(attrMessageIntegrity)
	if !ok || len(a.val) != sha1.Size {
		return false
	}
	h := hmac.New(sha1.New, []byte(key))
	h.Write(withLength(m.raw, a.at, sha1.Size))
	return hmac.Equal(h.Sum(nil), a.val)
}

// fingerprintOK checks FINGERPRINT, where there is one; it must be last.
func (m *stunMessage) fingerprintOK() bool {
	a, ok := m.get(attrFingerprint)
	if !ok {
		return true
	}
	if len(a.val) != 4 || a.at+8 != len(m.raw) {
		return false
	}
	return crc32.ChecksumIEEE(withLength(m.raw, a.at, 4))^stunFingerXOR == binary.BigEndian.Uint32(a.val)
}

// stunBuilder writes a message.
type stunBuilder struct{ b []byte }

func newSTUN(kind uint16, id [12]byte) *stunBuilder {
	b := make([]byte, stunHeader, 256)
	binary.BigEndian.PutUint16(b[0:2], kind)
	binary.BigEndian.PutUint32(b[4:8], stunMagicCookie)
	copy(b[8:20], id[:])
	return &stunBuilder{b: b}
}

func (s *stunBuilder) add(kind uint16, val []byte) {
	s.b = binary.BigEndian.AppendUint16(s.b, kind)
	s.b = binary.BigEndian.AppendUint16(s.b, uint16(len(val)))
	s.b = append(s.b, val...)
	for len(s.b)%4 != 0 {
		s.b = append(s.b, 0)
	}
	binary.BigEndian.PutUint16(s.b[2:4], uint16(len(s.b)-stunHeader))
}

// integrity adds MESSAGE-INTEGRITY with key.
func (s *stunBuilder) integrity(key string) {
	h := hmac.New(sha1.New, []byte(key))
	h.Write(withLength(s.b, len(s.b), sha1.Size))
	s.add(attrMessageIntegrity, h.Sum(nil))
}

// fingerprint adds FINGERPRINT, last.
func (s *stunBuilder) fingerprint() {
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], crc32.ChecksumIEEE(withLength(s.b, len(s.b), 4))^stunFingerXOR)
	s.add(attrFingerprint, v[:])
}

// xorAddress is an XOR-MAPPED-ADDRESS's value for ip:port.
func xorAddress(ip net.IP, port int, id [12]byte) []byte {
	family, addr := byte(1), ip.To4()
	if addr == nil {
		family, addr = 2, ip.To16()
	}
	v := make([]byte, 4+len(addr))
	v[1] = family
	binary.BigEndian.PutUint16(v[2:], uint16(port)^uint16(stunMagicCookie>>16))
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], stunMagicCookie)
	copy(key[4:], id[:])
	for i := range addr {
		v[4+i] = addr[i] ^ key[i]
	}
	return v
}
