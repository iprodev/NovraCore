// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

// Address types in the wire form of an Address. They are the values used
// by SOCKS5 (RFC 1928), so the same encoding serves the relay protocol and
// SOCKS5 alike.
const (
	AddrTypeIPv4   byte = 1
	AddrTypeDomain byte = 3
	AddrTypeIPv6   byte = 4
)

// ErrAddrType is returned for an address type that is not defined above.
var ErrAddrType = errors.New("transport: unsupported address type")

// AppendAddress appends the wire form of a: address type, address, and
// port in network byte order.
func AppendAddress(b []byte, a Address) []byte {
	if ip, ok := a.IP(); ok {
		if ip.Is4() {
			b = append(b, AddrTypeIPv4)
		} else {
			b = append(b, AddrTypeIPv6)
		}
		b = append(b, ip.AsSlice()...)
	} else {
		b = append(b, AddrTypeDomain, byte(len(a.host)))
		b = append(b, a.host...)
	}
	return binary.BigEndian.AppendUint16(b, a.port)
}

// ReadAddress reads the wire form written by AppendAddress.
func ReadAddress(r io.Reader) (Address, error) {
	var typ [1]byte
	if _, err := io.ReadFull(r, typ[:]); err != nil {
		return Address{}, err
	}

	var host []byte
	switch typ[0] {
	case AddrTypeIPv4:
		host = make([]byte, 4)
	case AddrTypeIPv6:
		host = make([]byte, 16)
	case AddrTypeDomain:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return Address{}, err
		}
		host = make([]byte, n[0])
	default:
		return Address{}, fmt.Errorf("%w: %d", ErrAddrType, typ[0])
	}
	if _, err := io.ReadFull(r, host); err != nil {
		return Address{}, err
	}
	var port [2]byte
	if _, err := io.ReadFull(r, port[:]); err != nil {
		return Address{}, err
	}
	p := binary.BigEndian.Uint16(port[:])

	if typ[0] != AddrTypeDomain {
		ip, _ := netip.AddrFromSlice(host)
		if p == 0 {
			return Address{}, fmt.Errorf("%w: port 0", ErrBadPort)
		}
		return AddressFromAddrPort(netip.AddrPortFrom(ip, p)), nil
	}
	// Domains go through the same validation as parsed text.
	return ParseAddress(fmt.Sprintf("%s:%d", host, p))
}
