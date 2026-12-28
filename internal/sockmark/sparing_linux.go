// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// spare has what comes on a connection over TCP be acknowledged with what goes on it, or two
// packets at once: as it begins, the system acknowledges each by itself. Not on, it goes by
// what the system sees fit from here on.
func spare(c syscall.RawConn, on bool) {
	quick := 1
	if on {
		quick = 0
	}
	c.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, quick) })
}
