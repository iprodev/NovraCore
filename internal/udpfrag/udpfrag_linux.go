// SPDX-License-Identifier: AGPL-3.0-or-later

package udpfrag

import "golang.org/x/sys/unix"

func supported() bool { return true }

// setting is how a socket finds the size that fits (ip(7), ipv6(7)): for IPv4, and
// for IPv6 where the socket is one of that.
type setting struct {
	v4, v6 int
	six    bool
}

// forbid sets the "don't fragment" mark on all the socket sends, and has a datagram
// that is larger than the line it goes out over refused (EMSGSIZE). What routers say
// of the way beyond it is not gone by: anybody could say it, and what does not fit
// there is dropped there. A socket for IPv6 carries IPv4 too, which goes by the
// setting for that.
func forbid(fd uintptr) (was setting, err error) {
	domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
	if err != nil {
		return was, err
	}
	was.six = domain == unix.AF_INET6
	if was.six {
		if was.v6, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER); err != nil {
			return was, err
		}
		if err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE); err != nil {
			return was, err
		}
	}
	if was.v4, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER); err != nil {
		return was, err
	}
	return was, unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
}

// restore puts back what was, where nothing else has set it since: a QUIC library has
// its own sockets refuse what does not fit as well.
func restore(fd uintptr, was setting) error {
	if was.six {
		if now, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER); err != nil {
			return err
		} else if now == unix.IPV6_PMTUDISC_PROBE {
			if err := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, was.v6); err != nil {
				return err
			}
		}
	}
	now, err := unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER)
	if err != nil || now != unix.IP_PMTUDISC_PROBE {
		return err
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, was.v4)
}
