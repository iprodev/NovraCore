// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// spare has what comes on a connection over TCP be acknowledged with what goes on it, or two
// packets at once: as it begins, the system acknowledges each by itself.
func spare(c syscall.RawConn) {
	c.Control(func(fd uintptr) { unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK, 0) })
}
