// SPDX-License-Identifier: AGPL-3.0-or-later

package udpfrag

import "golang.org/x/sys/windows"

func supported() bool { return true }

// Of ws2ipdef.h.
const (
	ipDontFragment = 14 // IP_DONTFRAGMENT
	ipv6DontFrag   = 14 // IPV6_DONTFRAG
	ipv6Only       = 27 // IPV6_V6ONLY
)

// setting is how the options were, of those that the socket has.
type setting struct {
	v4, v6    int
	four, six bool
}

// forbid sets IP_DONTFRAGMENT, and IPV6_DONTFRAG on a socket for IPv6, which may
// carry IPv4 too.
func forbid(fd uintptr) (was setting, err error) {
	h := windows.Handle(fd)
	at, err := windows.Getsockname(h)
	if err != nil {
		return was, err
	}
	was.four = true
	if _, was.six = at.(*windows.SockaddrInet6); was.six {
		only, err := windows.GetsockoptInt(h, windows.IPPROTO_IPV6, ipv6Only)
		was.four = err != nil || only == 0
		if was.v6, err = windows.GetsockoptInt(h, windows.IPPROTO_IPV6, ipv6DontFrag); err != nil {
			return was, err
		}
		if err := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6DontFrag, 1); err != nil {
			return was, err
		}
	}
	if !was.four {
		return was, nil
	}
	if was.v4, err = windows.GetsockoptInt(h, windows.IPPROTO_IP, ipDontFragment); err != nil {
		return was, err
	}
	return was, windows.SetsockoptInt(h, windows.IPPROTO_IP, ipDontFragment, 1)
}

func restore(fd uintptr, was setting) error {
	h := windows.Handle(fd)
	if was.six {
		if err := windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6DontFrag, was.v6); err != nil {
			return err
		}
	}
	if !was.four {
		return nil
	}
	return windows.SetsockoptInt(h, windows.IPPROTO_IP, ipDontFragment, was.v4)
}
