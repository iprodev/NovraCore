// SPDX-License-Identifier: AGPL-3.0-or-later

package udpsrc

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"unsafe"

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

// canCut reports whether the system takes many packets at once (udp(7), UDP_SEGMENT). Linux
// has it from 4.18 on; it is asked of 5 and later, as quic-go does, and as there an operator
// whose network does not get on with it says QUIC_GO_DISABLE_GSO=true.
func canCut(fd uintptr) bool {
	if off, err := strconv.ParseBool(os.Getenv("QUIC_GO_DISABLE_GSO")); err == nil && off {
		return false
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return false
	}
	major, _, _ := strings.Cut(unix.ByteSliceToString(u.Release[:]), ".")
	if n, err := strconv.Atoi(major); err != nil || n < 5 {
		return false
	}
	_, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT)
	return err == nil
}

// cutInto is what the system is told to have it cut what it is given into packets of size.
func cutInto(size int) []byte {
	b := make([]byte, unix.CmsgSpace(2))
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b[0]))
	h.Level, h.Type = unix.IPPROTO_UDP, unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(b[unix.CmsgLen(0):], uint16(size))
	return b
}

// cannotCut reports whether err is that what goes out by a line is not cut: the system says
// so of one whose card makes no checksums.
func cannotCut(err error) bool { return errors.Is(err, unix.EIO) }
