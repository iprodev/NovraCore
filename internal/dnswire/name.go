// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"encoding/base32"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

const (
	// maxNameLen is the longest textual name without its trailing dot.
	maxNameLen = 253
	// maxLabelLen is the longest DNS label.
	maxLabelLen = 63
	// maxWireName is the longest name in a message, its lengths and its end counted,
	// and headerLen what a message has before its question.
	maxWireName = 255
	headerLen   = 12
	// minUpstreamPayload is the smallest per-query capacity worth running
	// a tunnel over; zones that leave less are rejected.
	minUpstreamPayload = 50
	// minUpstreamPacket is the smallest upstream packet size the session
	// layer can work with (KCP's minimum MTU).
	minUpstreamPacket = 50
	// stealthPayload is what a query carries at most in the stealth
	// shape: just enough for packets of minUpstreamPacket in every
	// profile, which keeps names at about half the length they may have.
	stealthPayload = 64
)

// shape is how the data of a query is laid out in its name: how much one
// name carries, and how long its labels are. The server joins the labels
// before decoding, so the shape is the client's choice alone.
type shape struct {
	// payload caps the bytes per query; zero means as many as fit.
	payload int
	// Data labels are between minLabel and maxLabel characters long,
	// chosen at random for each label when the two differ.
	minLabel, maxLabel int
}

var (
	// fullShape fills names to the limit, in labels of the full 63
	// characters: the most data per query, and the look of a tunnel.
	fullShape = shape{minLabel: maxLabelLen, maxLabel: maxLabelLen}
	// stealthShape gives up most of that room to look less like one:
	// names about half as long, and labels of no fixed length, like the
	// hashes and identifiers many ordinary services put in names.
	stealthShape = shape{payload: stealthPayload, minLabel: 10, maxLabel: 30}
)

func shapeFor(stealth bool) shape {
	if stealth {
		return stealthShape
	}
	return fullShape
}

// Data in names is written five bits a character, as in base32, but not in its
// alphabet: a network was seen to stop DNS over UDP by the letters of the names that are
// asked for, once most of a socket's are a-z and 2-7 alone (docs/ARCHITECTURE.md, 7.1). This one
// has every digit, and is without the letters that are taken for some. It is written in lower
// case and read in any, because resolvers may change the case of query names.
const nameAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

var nameEncoding = base32.NewEncoding(nameAlphabet).WithPadding(base32.NoPadding)

// marks are the digits that base32 does not have. A name's data begins with one, drawn at
// random, which says nothing: by it a short name, too, is seen not to be base32, whatever
// its data is. A name without one is none of the tunnel's.
const marks = "0189"

// mark returns one of them.
func mark() byte { return marks[rand.IntN(len(marks))] }

// ErrBadZone is returned by ParseZone.
var ErrBadZone = errors.New("dnswire: invalid zone")

// Zone is a validated tunnel zone: lowercase, without a trailing dot.
type Zone struct {
	name string
}

// ParseZone validates a zone name such as "t.example.com".
func ParseZone(s string) (Zone, error) {
	name := strings.TrimSuffix(strings.ToLower(s), ".")
	if name == "" {
		return Zone{}, fmt.Errorf("%w: empty", ErrBadZone)
	}
	for _, label := range strings.Split(name, ".") {
		if !validLabel(label) {
			return Zone{}, fmt.Errorf("%w: %q", ErrBadZone, s)
		}
	}
	z := Zone{name: name}
	if fullShape.capacity(z) < minUpstreamPayload {
		return Zone{}, fmt.Errorf("%w: %q is too long to leave room for data", ErrBadZone, s)
	}
	return z, nil
}

// String returns the zone without a trailing dot.
func (z Zone) String() string { return z.name }

func validLabel(l string) bool {
	if len(l) == 0 || len(l) > maxLabelLen || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// nameLen returns the longest a name carrying n payload bytes under z can
// get in this shape, without the trailing dot: that is with every label as
// short as the shape allows.
func (s shape) nameLen(n int, z Zone) int {
	chars := 1 + nameEncoding.EncodedLen(n) // the mark, and the data
	labels := (chars + s.minLabel - 1) / s.minLabel
	return chars + labels + len(z.name) // one dot after each data label
}

// capacityIn is the largest payload that one query name carries under any of zones.
func (s shape) capacityIn(zones []Zone) int {
	n := s.capacity(zones[0])
	for _, z := range zones[1:] {
		n = min(n, s.capacity(z))
	}
	return n
}

// capacity is the largest payload, in bytes, that one query name under z
// carries in this shape.
func (s shape) capacity(z Zone) int {
	n := 0
	for (s.payload == 0 || n < s.payload) && s.nameLen(n+1, z) <= maxNameLen {
		n++
	}
	return n
}

// errNameTooLong is returned when a payload does not fit in a query name.
var errNameTooLong = errors.New("dnswire: payload does not fit in a query name")

// encode returns the fully qualified query name carrying payload. No two names of the same
// payload need be alike: a query that is asked again, or under another zone (Rename), keeps the
// name it has, by which the server knows the copies of one.
func (s shape) encode(payload []byte, z Zone) (dnsmessage.Name, error) {
	if len(payload) > s.capacity(z) {
		return dnsmessage.Name{}, errNameTooLong
	}
	enc := string(mark()) + nameEncoding.EncodeToString(payload)
	var b strings.Builder
	b.Grow(s.nameLen(len(payload), z) + 1)
	for len(enc) > 0 {
		n := s.minLabel
		if s.maxLabel > s.minLabel {
			n += rand.IntN(s.maxLabel - s.minLabel + 1)
		}
		n = min(n, len(enc))
		b.WriteString(enc[:n])
		b.WriteByte('.')
		enc = enc[n:]
	}
	b.WriteString(z.name)
	b.WriteByte('.')
	return dnsmessage.NewName(b.String())
}

// splitName reports whether name is z or inside it, and returns the labels
// before the zone with their dots, in the original case.
func splitName(name string, z Zone) (prefix string, inZone bool) {
	name = strings.TrimSuffix(name, ".")
	if len(name) < len(z.name) || !strings.EqualFold(name[len(name)-len(z.name):], z.name) {
		return "", false
	}
	if len(name) == len(z.name) {
		return "", true
	}
	if name[len(name)-len(z.name)-1] != '.' {
		return "", false // e.g. "xt.example.com" is not inside "t.example.com"
	}
	return name[:len(name)-len(z.name)-1], true
}

// splitIn is splitName for the zone among zones that name is in: the longest, where one
// is inside another.
func splitIn(name string, zones []Zone) (prefix string, z Zone, ok bool) {
	for _, o := range zones {
		if p, in := splitName(name, o); in && (!ok || len(o.name) > len(z.name)) {
			prefix, z, ok = p, o, true
		}
	}
	return prefix, z, ok
}

// OtherZones are names of others' as zones a query can go under, without those that are
// none, or that z is.
func OtherZones(names []string, z Zone) []Zone {
	var out []Zone
	for _, n := range names {
		if o, err := ParseZone(n); err == nil && o != z && !slices.Contains(out, o) {
			out = append(out, o)
		}
	}
	return out
}

// Rename is query, one for a name in z, for the same name under another zone: the
// labels that carry data are the same, by which the server knows the two for one.
func Rename(query []byte, z, to Zone) ([]byte, error) {
	// The question is the first thing after the header, and its name is never
	// compressed: labels, each with its length, to one of length 0.
	end := headerLen
	for {
		if end >= len(query) {
			return nil, ErrMalformed
		}
		n := int(query[end])
		if n > maxLabelLen {
			return nil, ErrMalformed
		}
		end += 1 + n
		if n == 0 {
			break
		}
	}
	own := z.wire()
	at := end - len(own)
	if at < headerLen || !bytes.EqualFold(query[at:end], own) {
		return nil, fmt.Errorf("dnswire: the query is not for a name in %s", z)
	}
	other := to.wire()
	if at-headerLen+len(other) > maxWireName {
		return nil, errNameTooLong
	}
	out := make([]byte, 0, len(query)-len(own)+len(other))
	out = append(out, query[:at]...)
	out = append(out, other...)
	return append(out, query[end:]...), nil
}

// wire is the zone's name as a message has it, the root's empty label with it.
func (z Zone) wire() []byte {
	b := make([]byte, 0, len(z.name)+2)
	for label := range strings.SplitSeq(z.name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	return append(b, 0)
}

// errNoMark is returned for a name that is none of the tunnel's by its first character.
var errNoMark = errors.New("dnswire: a name without its mark")

// decodePrefix decodes the data labels of a query name.
func decodePrefix(prefix string) ([]byte, error) {
	enc := strings.ToLower(strings.ReplaceAll(prefix, ".", ""))
	if enc == "" || !strings.Contains(marks, enc[:1]) {
		return nil, errNoMark
	}
	return nameEncoding.DecodeString(enc[1:])
}

// RandomLabel returns a label of n characters, one at least, that looks as the beginning of
// a tunnel's name does, and carries nothing.
func RandomLabel(n int) string {
	b := make([]byte, n)
	b[0] = mark()
	for i := 1; i < n; i++ {
		b[i] = nameAlphabet[rand.IntN(len(nameAlphabet))]
	}
	return string(b)
}
