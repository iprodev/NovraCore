// SPDX-License-Identifier: AGPL-3.0-or-later

package udpfrag

import (
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// supported: on macOS 15 (Darwin 24) and newer. Before it, IPV6_DONTFRAG said nothing
// of what a socket for IPv6 sends over IPv4, and each way in is such a one.
var supported = sync.OnceValue(func() bool {
	var uts unix.Utsname
	if unix.Uname(&uts) != nil {
		return false
	}
	major, _, _ := strings.Cut(unix.ByteSliceToString(uts.Release[:]), ".")
	n, err := strconv.Atoi(major)
	return err == nil && n >= 24
})

// ipv6DontFrag is IPV6_DONTFRAG (netinet6/in6.h).
const ipv6DontFrag = 62

// setting is how the option of the socket's family was.
type setting struct {
	level, option, was int
}

// forbid sets IP_DONTFRAG, or IPV6_DONTFRAG on a socket for IPv6, which goes for
// IPv4 through it too.
func forbid(fd uintptr) (was setting, err error) {
	at, err := unix.Getsockname(int(fd))
	if err != nil {
		return was, err
	}
	was = setting{level: unix.IPPROTO_IP, option: unix.IP_DONTFRAG}
	if _, six := at.(*unix.SockaddrInet6); six {
		was = setting{level: unix.IPPROTO_IPV6, option: ipv6DontFrag}
	}
	if was.was, err = unix.GetsockoptInt(int(fd), was.level, was.option); err != nil {
		return was, err
	}
	return was, unix.SetsockoptInt(int(fd), was.level, was.option, 1)
}

func restore(fd uintptr, was setting) error {
	return unix.SetsockoptInt(int(fd), was.level, was.option, was.was)
}
