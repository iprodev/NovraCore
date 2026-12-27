// SPDX-License-Identifier: AGPL-3.0-or-later

package udpsrc

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// ask has the system say with each packet where it came to (ip(7), ipv6(7)). A socket for
// IPv6 carries IPv4 too, and says that in either way.
func ask(fd uintptr) bool {
	v4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_PKTINFO, 1)
	v6 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVPKTINFO, 1)
	return v4 == nil || v6 == nil
}

// cameTo reads what the system said with a packet. One to a group or to all on a line came to
// no address of the machine's; and of an address that is one on its line alone (link-local),
// a line has one, which the system sends from by itself.
func cameTo(said []byte) (at netip.Addr) {
	for len(said) > 0 {
		h, body, rest, err := unix.ParseOneSocketControlMessage(said)
		if err != nil {
			return at
		}
		switch {
		case h.Level == unix.IPPROTO_IP && h.Type == unix.IP_PKTINFO && len(body) >= unix.SizeofInet4Pktinfo:
			// The interface, the machine's address, and the one in the packet's head.
			return netip.AddrFrom4([4]byte(body[4:8]))
		case h.Level == unix.IPPROTO_IPV6 && h.Type == unix.IPV6_PKTINFO && len(body) >= unix.SizeofInet6Pktinfo:
			if a := netip.AddrFrom16([16]byte(body[:16])).Unmap(); !a.IsMulticast() && !a.IsLinkLocalUnicast() {
				at = a
			}
		}
		said = rest
	}
	return at
}

// sendFrom is what the system is told to send a packet from at. The interface is left to it, as
// it is for TCP: the way out need not be the way in.
func sendFrom(at netip.Addr) []byte {
	if at.Is4() {
		return unix.PktInfo4(&unix.Inet4Pktinfo{Spec_dst: at.As4()})
	}
	return unix.PktInfo6(&unix.Inet6Pktinfo{Addr: at.As16()})
}
