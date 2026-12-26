// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync/atomic"
)

// ClientID routes upstream packets to one tunnel session on the server. It
// is random per session and is not an identity. Profiles use a prefix of it.
type ClientID [8]byte

// NewClientID returns a random ClientID.
func NewClientID() ClientID {
	var id ClientID
	rand.Read(id[:])
	return id
}

// String returns the ID in hex.
func (id ClientID) String() string { return hex.EncodeToString(id[:]) }

// ErrMalformed is returned for payloads that do not parse.
var ErrMalformed = errors.New("dnswire: malformed payload")

// Profile is a DNS wire format: how a client ID and packets become the
// payload of a query name, and how packets become the payload of a TXT
// answer.
type Profile interface {
	// Name is the profile name used in configuration.
	Name() string

	// UpstreamSize is the payload size of a query carrying packets
	// (none for a poll).
	UpstreamSize(packets [][]byte) int
	// AppendUpstream appends the payload of such a query to dst; twin
	// marks a query that may come twice (twins.go).
	AppendUpstream(dst []byte, id ClientID, twin bool, packets [][]byte) []byte
	// ParseUpstream extracts the client ID, the twin mark and the packets
	// from a query payload. Returned packets alias payload.
	ParseUpstream(payload []byte) (id ClientID, twin bool, packets [][]byte, err error)

	// FrameSize is the downstream size of one packet of n bytes.
	FrameSize(n int) int
	// AppendFrame appends one downstream packet to dst.
	AppendFrame(dst, packet []byte) []byte
	// ParseDownstream extracts the packets from a TXT answer payload.
	ParseDownstream(payload []byte) ([][]byte, error)

	// MaxPacket is the largest packet the format can express upstream,
	// regardless of name length.
	MaxPacket() int
}

// Native is Novra's wire format, the only one.
var Native Profile = nativeProfile{}

// ProfileByName returns the profile with the given configuration name.
// "compat", dnstt's wire format, is no longer spoken.
func ProfileByName(name string) (Profile, error) {
	switch name {
	case "", Native.Name():
		return Native, nil
	case "compat":
		return nil, errors.New("dnswire: the dnstt wire format (compat) is no longer spoken; ask the server for a new link")
	}
	return nil, fmt.Errorf("dnswire: unknown profile %q", name)
}

// The nonce of each query is a count taken through a keyed permutation: no
// two of the next 65536 queries of this process share a name, where two
// random nonces of two bytes would meet within a few hundred. So a
// resolver's cache answers none of them, and a server tells a query sent
// again, its twin or a resolver's retry, from another query (twins.go). Through the permutation
// the nonces look no more ordered than random ones.
var (
	nonceCount atomic.Uint32
	nonceKeys  [4]uint8
)

func init() {
	var seed [6]byte
	rand.Read(seed[:])
	copy(nonceKeys[:], seed[:4])
	nonceCount.Store(uint32(seed[4])<<8 | uint32(seed[5]))
}

// nextNonce returns the next nonce: a four-round Feistel network, keyed
// at random, over the count; a permutation of 16 bits, whatever its round.
func nextNonce() uint16 {
	x := uint16(nonceCount.Add(1))
	l, r := uint8(x>>8), uint8(x)
	for _, k := range nonceKeys {
		l, r = r, l^uint8((uint32(r)+uint32(k)+1)*0x9e3779b1>>24)
	}
	return uint16(l)<<8 | uint16(r)
}

// ---------------------------------------------------------------------------
// Native
//
//	upstream:   hdr(1) | client id(4) | nonce(2) | { uvarint len | bytes }*
//	downstream: { uvarint len | bytes }*
//
// hdr holds the version (2) in its top three bits, and in its lowest bit
// whether the query may come twice, through the resolvers of two services:
// the server then keeps its answer for the copy that comes late (twins.go).
// The other bits are zero. A query of another version, an older client's,
// is malformed: it is turned away whole, never read as one of this.

const (
	nativeVersion   = 2
	nativeHeader    = nativeVersion << 5
	nativeTwin      = 1 // in hdr: the query may come twice
	nativeIDLen     = 4
	nativeNonceLen  = 2
	nativeOverhead  = 1 + nativeIDLen + nativeNonceLen
	nativeMaxPacket = 1 << 14 // two uvarint bytes are always enough
)

type nativeProfile struct{}

func (nativeProfile) Name() string   { return "native" }
func (nativeProfile) MaxPacket() int { return nativeMaxPacket }

func (nativeProfile) UpstreamSize(packets [][]byte) int {
	n := nativeOverhead
	for _, p := range packets {
		n += uvarintLen(len(p)) + len(p)
	}
	return n
}

func (nativeProfile) AppendUpstream(dst []byte, id ClientID, twin bool, packets [][]byte) []byte {
	hdr := byte(nativeHeader)
	if twin {
		hdr |= nativeTwin
	}
	dst = append(dst, hdr)
	dst = append(dst, id[:nativeIDLen]...)
	dst = binary.BigEndian.AppendUint16(dst, nextNonce())

	for _, p := range packets {
		dst = binary.AppendUvarint(dst, uint64(len(p)))
		dst = append(dst, p...)
	}
	return dst
}

func (nativeProfile) ParseUpstream(b []byte) (id ClientID, twin bool, packets [][]byte, err error) {
	if len(b) < nativeOverhead || b[0]&^nativeTwin != nativeHeader {
		return id, false, nil, ErrMalformed
	}
	copy(id[:], b[1:1+nativeIDLen])
	packets, err = parseUvarintFrames(b[nativeOverhead:])
	if err != nil {
		return ClientID{}, false, nil, err
	}
	return id, b[0]&nativeTwin != 0, packets, nil
}

func (nativeProfile) FrameSize(n int) int { return uvarintLen(n) + n }

func (nativeProfile) AppendFrame(dst, p []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(p)))
	return append(dst, p...)
}

func (nativeProfile) ParseDownstream(b []byte) ([][]byte, error) {
	return parseUvarintFrames(b)
}

func parseUvarintFrames(b []byte) ([][]byte, error) {
	var packets [][]byte
	for len(b) > 0 {
		n, k := binary.Uvarint(b)
		if k <= 0 || n > uint64(len(b)-k) {
			return nil, ErrMalformed
		}
		packets = append(packets, b[k:k+int(n)])
		b = b[k+int(n):]
	}
	return packets, nil
}

func uvarintLen(n int) int {
	l := 1
	for n >= 0x80 {
		n >>= 7
		l++
	}
	return l
}

// upstreamMTU is the largest single packet a client can send per query, under any of
// zones.
func upstreamMTU(p Profile, s shape, zones []Zone) int {
	capacity := s.capacityIn(zones)
	empty := p.UpstreamSize([][]byte{{}})
	return min(capacity-empty-1, p.MaxPacket()) // -1: a longer length prefix
}
