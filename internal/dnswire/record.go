// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Record is the type of DNS record that carries downstream data. The client
// chooses it by the type of its queries, and the server answers in kind.
type Record dnsmessage.Type

// The record types.
const (
	// RecordTXT carries the most per answer and is the default.
	RecordTXT = Record(dnsmessage.TypeTXT)
	// RecordAAAA carries about half of that, as IPv6 addresses. It gets
	// through resolvers that block or throttle TXT, and AAAA is a type
	// every device asks for all the time.
	RecordAAAA = Record(dnsmessage.TypeAAAA)
)

// RecordByName returns the record type with the given configuration name;
// the empty name is TXT.
func RecordByName(name string) (Record, error) {
	switch strings.ToLower(name) {
	case "", "txt":
		return RecordTXT, nil
	case "aaaa":
		return RecordAAAA, nil
	}
	return 0, fmt.Errorf("dnswire: unknown record type %q (want txt or aaaa)", name)
}

// String returns the configuration name of the record type.
func (r Record) String() string {
	if r == RecordAAAA {
		return "aaaa"
	}
	return "txt"
}

// recordOf returns the record type that answers queries of type t, if
// queries of that type can be tunnel queries at all.
func recordOf(t dnsmessage.Type) (Record, bool) {
	switch Record(t) {
	case RecordTXT, RecordAAAA:
		return Record(t), true
	}
	return 0, false
}

const (
	// rrOverhead is the size of a resource record besides its data, with
	// the owner name compressed to a pointer.
	rrOverhead = 2 + 10

	// An AAAA record carries data as an address: a lead byte that puts
	// the address in global unicast space, where no resolver filters it
	// out as private; the position of the record among its siblings, as
	// resolvers reorder record sets and drop duplicates; and aaaaChunk
	// bytes of data. The data of all records, put in order, is a two-byte
	// length followed by the payload and zero padding.
	aaaaLead  = 0x26
	aaaaChunk = 16 - 2
	// aaaaMaxRecords is as many records as one position byte can number.
	aaaaMaxRecords = 256
)

// capacity is the largest payload that fits in records of this type within
// room bytes of a response.
func (r Record) capacity(room int) int {
	if r == RecordAAAA {
		n := min(room/(rrOverhead+16), aaaaMaxRecords)
		return max(n*aaaaChunk-2, 0)
	}
	return txtCapacity(room - rrOverhead)
}

// appendAnswer adds the records carrying payload, owned by name, to the
// answer section being built. There is always at least one record.
func (r Record) appendAnswer(b *dnsmessage.Builder, name dnsmessage.Name, payload []byte) error {
	hdr := dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: responseTTL}
	if r != RecordAAAA {
		return b.TXTResource(hdr, dnsmessage.TXTResource{TXT: splitTXT(payload)})
	}
	for _, addr := range aaaaEncode(payload) {
		if err := b.AAAAResource(hdr, dnsmessage.AAAAResource{AAAA: addr}); err != nil {
			return err
		}
	}
	return nil
}

// aaaaEncode returns payload as addresses.
func aaaaEncode(payload []byte) [][16]byte {
	data := make([]byte, 2, 2+len(payload))
	binary.BigEndian.PutUint16(data, uint16(len(payload)))
	data = append(data, payload...)
	addrs := make([][16]byte, (len(data)+aaaaChunk-1)/aaaaChunk)
	for i := range addrs {
		addrs[i][0], addrs[i][1] = aaaaLead, byte(i)
		copy(addrs[i][2:], data[i*aaaaChunk:])
	}
	return addrs
}

// aaaaDecode returns the payload carried by addrs, in whatever order they
// arrived. A set with a record missing, doubled or foreign is rejected.
func aaaaDecode(addrs [][16]byte) ([]byte, error) {
	if len(addrs) == 0 || len(addrs) > aaaaMaxRecords {
		return nil, errNotResponse
	}
	data := make([]byte, len(addrs)*aaaaChunk)
	seen := make([]bool, len(addrs))
	for _, a := range addrs {
		i := int(a[1])
		if a[0] != aaaaLead || i >= len(addrs) || seen[i] {
			return nil, errNotResponse
		}
		seen[i] = true
		copy(data[i*aaaaChunk:], a[2:])
	}
	n := int(binary.BigEndian.Uint16(data))
	if n > len(data)-2 {
		return nil, errNotResponse
	}
	return data[2 : 2+n], nil
}
