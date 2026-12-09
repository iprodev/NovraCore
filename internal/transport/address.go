// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Errors returned by ParseAddress.
var (
	ErrMissingPort = errors.New("transport: address has no port")
	ErrBadPort     = errors.New("transport: invalid port")
	ErrBadHost     = errors.New("transport: invalid host")
)

// maxDomainLength is the longest textual domain name RFC 1035 allows.
const maxDomainLength = 253

// Address is a destination: an IP address or a domain name, plus a port.
// Domains are kept unresolved so that resolution can happen at the far end
// of a tunnel instead of leaking to the local network.
type Address struct {
	host string
	ip   netip.Addr
	port uint16
}

// AddressFromAddrPort returns the Address for an IP address and port.
func AddressFromAddrPort(ap netip.AddrPort) Address {
	ip := ap.Addr().Unmap()
	return Address{host: ip.String(), ip: ip, port: ap.Port()}
}

// ParseAddress parses "host:port", where host is an IPv4 address, a
// bracketed IPv6 address or a domain name. Domains are lowercased and a
// trailing dot is removed.
func ParseAddress(s string) (Address, error) {
	sep := strings.LastIndexByte(s, ':')
	if sep < 0 {
		return Address{}, fmt.Errorf("%w: %q", ErrMissingPort, s)
	}
	host, portText := s[:sep], s[sep+1:]

	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Address{}, fmt.Errorf("%w: %q", ErrBadPort, portText)
	}

	if strings.HasPrefix(host, "[") {
		if !strings.HasSuffix(host, "]") {
			return Address{}, fmt.Errorf("%w: %q", ErrBadHost, host)
		}
		ip, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return Address{}, fmt.Errorf("%w: %q", ErrBadHost, host)
		}
		return AddressFromAddrPort(netip.AddrPortFrom(ip, uint16(port))), nil
	}
	if strings.Contains(host, ":") {
		// An IPv6 address must be bracketed when a port follows it.
		return Address{}, fmt.Errorf("%w: unbracketed IPv6 %q", ErrBadHost, host)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return AddressFromAddrPort(netip.AddrPortFrom(ip, uint16(port))), nil
	}

	domain := strings.TrimSuffix(strings.ToLower(host), ".")
	if !validDomain(domain) {
		return Address{}, fmt.Errorf("%w: %q", ErrBadHost, host)
	}
	return Address{host: domain, port: uint16(port)}, nil
}

// Host returns the IP address or domain name, without brackets.
func (a Address) Host() string { return a.host }

// Port returns the port.
func (a Address) Port() uint16 { return a.port }

// IP returns the address as an IP, and false if it is a domain name.
func (a Address) IP() (netip.Addr, bool) { return a.ip, a.ip.IsValid() }

// IsZero reports whether a is the zero Address.
func (a Address) IsZero() bool { return a.host == "" && a.port == 0 }

// String returns the address in "host:port" form, bracketing IPv6 hosts.
func (a Address) String() string {
	return net.JoinHostPort(a.host, strconv.Itoa(int(a.port)))
}

// validDomain reports whether s is a syntactically valid lowercase domain
// name: dot-separated labels of 1–63 letters, digits or hyphens, with no
// label starting or ending in a hyphen, and a top-level label that is not
// all digits (so a malformed IP address is never taken for a domain).
// Underscores are accepted because they appear in real service names.
func validDomain(s string) bool {
	if s == "" || len(s) > maxDomainLength {
		return false
	}
	labels := strings.Split(s, ".")
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}
