// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"golang.org/x/sys/unix"
)

const disorders = true

// ttlOf and setTTLOf are through how many routers fd's packets go.
func ttlOf(fd uintptr, six bool) (int, error) {
	if six {
		return unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS)
	}
	return unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
}

func setTTLOf(fd uintptr, six bool, ttl int) error {
	if six {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
}
