// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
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
	// AppendUpstream appends the payload of such a query to dst.
	AppendUpstream(dst []byte, id ClientID, packets [][]byte) []byte
	// ParseUpstream extracts the client ID and packets from a query
	// payload. Returned packets alias payload.
	ParseUpstream(payload []byte) (ClientID, [][]byte, error)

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

// ---------------------------------------------------------------------------
// Native
//
//	upstream:   hdr(1) | client id(2) | nonce(2) | { uvarint len | bytes }*
//	downstream: { uvarint len | bytes }*
//
// hdr holds the version (1) in its top three bits; the other bits are zero.

const (
	nativeVersion   = 1
	nativeHeader    = nativeVersion << 5
	nativeIDLen     = 2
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

func (nativeProfile) AppendUpstream(dst []byte, id ClientID, packets [][]byte) []byte {
	dst = append(dst, nativeHeader)
	dst = append(dst, id[:nativeIDLen]...)
	var nonce [nativeNonceLen]byte
	rand.Read(nonce[:])
	dst = append(dst, nonce[:]...)
	for _, p := range packets {
		dst = binary.AppendUvarint(dst, uint64(len(p)))
		dst = append(dst, p...)
	}
	return dst
}

func (nativeProfile) ParseUpstream(b []byte) (ClientID, [][]byte, error) {
	var id ClientID
	if len(b) < nativeOverhead || b[0] != nativeHeader {
		return id, nil, ErrMalformed
	}
	copy(id[:], b[1:1+nativeIDLen])
	packets, err := parseUvarintFrames(b[nativeOverhead:])
	return id, packets, err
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

// upstreamMTU is the largest single packet a client can send per query.
func upstreamMTU(p Profile, s shape, z Zone) int {
	capacity := s.capacity(z)
	empty := p.UpstreamSize([][]byte{{}})
	return min(capacity-empty-1, p.MaxPacket()) // -1: a longer length prefix
}
