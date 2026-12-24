// SPDX-License-Identifier: AGPL-3.0-or-later

// Package stunmsg reads and writes STUN messages (RFC 8489), as ICE
// and TURN use them, with their checks, MESSAGE-INTEGRITY and
// FINGERPRINT.
package stunmsg

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"
	"net"
)

const (
	Header      = 20
	MagicCookie = 0x2112A442
	fingerXOR   = 0x5354554e

	BindingRequest = 0x0001
	BindingSuccess = 0x0101

	AttrUsername         = 0x0006
	AttrMessageIntegrity = 0x0008
	AttrXORMappedAddress = 0x0020
	AttrPriority         = 0x0024
	AttrFingerprint      = 0x8028
	AttrICEControlling   = 0x802a
	AttrGoogNetworkInfo  = 0xc057
)

// Is says whether a packet is STUN, not DTLS (RFC 7983), and whole.
func Is(b []byte) bool {
	return len(b) >= Header && b[0]&0xc0 == 0 &&
		binary.BigEndian.Uint32(b[4:8]) == MagicCookie &&
		int(binary.BigEndian.Uint16(b[2:4]))+Header <= len(b)
}

// stunAttr is an attribute of a message: its type, its value, and where
// its header starts in the message.
type Attr struct {
	Kind  uint16
	Value []byte
	At    int
}

// stunMessage is a message read.
type Message struct {
	Kind  uint16
	ID    [12]byte
	Attrs []Attr
	Raw   []byte
}

// Parse reads a message; false if it is not one, whole.
func Parse(b []byte) (*Message, bool) {
	if !Is(b) {
		return nil, false
	}
	n := Header + int(binary.BigEndian.Uint16(b[2:4]))
	m := &Message{Kind: binary.BigEndian.Uint16(b[0:2]), Raw: b[:n]}
	copy(m.ID[:], b[8:20])
	for i := Header; i < n; {
		if i+4 > n {
			return nil, false
		}
		kind, l := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		if i+4+l > n {
			return nil, false
		}
		m.Attrs = append(m.Attrs, Attr{Kind: kind, Value: b[i+4 : i+4+l], At: i})
		i += 4 + (l+3)&^3
	}
	return m, true
}

func (m *Message) Get(kind uint16) (Attr, bool) {
	for _, a := range m.Attrs {
		if a.Kind == kind {
			return a, true
		}
	}
	return Attr{}, false
}

// withLength is the message up to at, its header's length set to end
// after an attribute of n bytes there: what an integrity or a
// fingerprint is computed over.
func withLength(raw []byte, at, n int) []byte {
	b := append([]byte(nil), raw[:at]...)
	binary.BigEndian.PutUint16(b[2:4], uint16(at-Header+4+n))
	return b
}

// integrityOK checks MESSAGE-INTEGRITY with key (short-term: the
// password).
func (m *Message) IntegrityOK(key string) bool {
	a, ok := m.Get(AttrMessageIntegrity)
	if !ok || len(a.Value) != sha1.Size {
		return false
	}
	h := hmac.New(sha1.New, []byte(key))
	h.Write(withLength(m.Raw, a.At, sha1.Size))
	return hmac.Equal(h.Sum(nil), a.Value)
}

// fingerprintOK checks FINGERPRINT, where there is one; it must be last.
func (m *Message) FingerprintOK() bool {
	a, ok := m.Get(AttrFingerprint)
	if !ok {
		return true
	}
	if len(a.Value) != 4 || a.At+8 != len(m.Raw) {
		return false
	}
	return crc32.ChecksumIEEE(withLength(m.Raw, a.At, 4))^fingerXOR == binary.BigEndian.Uint32(a.Value)
}

// Builder writes a message.
type Builder struct{ B []byte }

func New(kind uint16, id [12]byte) *Builder {
	b := make([]byte, Header, 256)
	binary.BigEndian.PutUint16(b[0:2], kind)
	binary.BigEndian.PutUint32(b[4:8], MagicCookie)
	copy(b[8:20], id[:])
	return &Builder{B: b}
}

func (s *Builder) Add(kind uint16, val []byte) {
	s.B = binary.BigEndian.AppendUint16(s.B, kind)
	s.B = binary.BigEndian.AppendUint16(s.B, uint16(len(val)))
	s.B = append(s.B, val...)
	for len(s.B)%4 != 0 {
		s.B = append(s.B, 0)
	}
	binary.BigEndian.PutUint16(s.B[2:4], uint16(len(s.B)-Header))
}

// Integrity adds MESSAGE-INTEGRITY with key.
func (s *Builder) Integrity(key string) {
	h := hmac.New(sha1.New, []byte(key))
	h.Write(withLength(s.B, len(s.B), sha1.Size))
	s.Add(AttrMessageIntegrity, h.Sum(nil))
}

// Fingerprint adds FINGERPRINT, last.
func (s *Builder) Fingerprint() {
	var v [4]byte
	binary.BigEndian.PutUint32(v[:], crc32.ChecksumIEEE(withLength(s.B, len(s.B), 4))^fingerXOR)
	s.Add(AttrFingerprint, v[:])
}

// XORAddress is an XOR-MAPPED-ADDRESS's value (or another XOR address's)
// for ip:port.
func XORAddress(ip net.IP, port int, id [12]byte) []byte {
	family, addr := byte(1), ip.To4()
	if addr == nil {
		family, addr = 2, ip.To16()
	}
	v := make([]byte, 4+len(addr))
	v[1] = family
	binary.BigEndian.PutUint16(v[2:], uint16(port)^uint16(MagicCookie>>16))
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], MagicCookie)
	copy(key[4:], id[:])
	for i := range addr {
		v[4+i] = addr[i] ^ key[i]
	}
	return v
}

// LongTermKey is the key of long-term credentials (RFC 8489, 9.2.2):
// MD5(username:realm:password).
func LongTermKey(username, realm, password string) string {
	sum := md5.Sum([]byte(username + ":" + realm + ":" + password))
	return string(sum[:])
}

// ParseXORAddress reads an XOR address's value.
func ParseXORAddress(v []byte, id [12]byte) (net.IP, int, bool) {
	if len(v) < 8 {
		return nil, 0, false
	}
	n := 4
	if v[1] == 2 {
		n = 16
	}
	if len(v) < 4+n {
		return nil, 0, false
	}
	var key [16]byte
	binary.BigEndian.PutUint32(key[:], MagicCookie)
	copy(key[4:], id[:])
	ip := make(net.IP, n)
	for i := range ip {
		ip[i] = v[4+i] ^ key[i]
	}
	return ip, int(binary.BigEndian.Uint16(v[2:]) ^ uint16(MagicCookie>>16)), true
}

// iceChars are what an ICE user name fragment is made of (RFC 8839).
const iceChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// CallStart is how a call from a browser begins on the wire, for a flow that
// is to be taken for one: two binding requests, one right after the other, as
// Chrome checks a pair of addresses with (ICE, RFC 8445), of one call, with
// the same user name and tie-breaker, each a transaction of its own. New each
// time. No one can answer them: their integrity is of no password.
func CallStart() [2][]byte {
	var r [8 + 8 + 2*(12+sha1.Size)]byte
	rand.Read(r[:])
	user := make([]byte, 0, 9)
	for i, c := range r[:8] {
		if i == 4 {
			user = append(user, ':')
		}
		user = append(user, iceChars[c%64])
	}
	tieBreaker, rest := r[8:16], r[16:]
	var out [2][]byte
	for i := range out {
		b := New(BindingRequest, [12]byte(rest))
		b.Add(AttrUsername, user)
		b.Add(AttrGoogNetworkInfo, []byte{0, 1, 0, 10}) // the first network, of cost 10
		b.Add(AttrICEControlling, tieBreaker)
		b.Add(AttrPriority, []byte{0x6e, 0x7f, 0x1e, 0xff}) // of a peer reflexive address
		b.Add(AttrMessageIntegrity, rest[12:12+sha1.Size])
		b.Fingerprint()
		out[i], rest = b.B, rest[12+sha1.Size:]
	}
	return out
}
