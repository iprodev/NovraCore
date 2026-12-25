// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"golang.org/x/sys/windows"
)

const disorders = true

// ttlOf and setTTLOf are through how many routers fd's packets go.
func ttlOf(fd uintptr, six bool) (int, error) {
	if six {
		return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS)
	}
	return windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL)
}

func setTTLOf(fd uintptr, six bool, ttl int) error {
	if six {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_UNICAST_HOPS, ttl)
	}
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, windows.IP_TTL, ttl)
}
