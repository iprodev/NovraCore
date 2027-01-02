// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// waits is how much came on a socket that was not read yet, and whether its far end said that
// nothing comes after.
func waits(raw syscall.RawConn) (n int, over bool) {
	raw.Control(func(fd uintptr) {
		n, _ = unix.IoctlGetInt(int(fd), unix.SIOCINQ)
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
		if k, err := unix.Poll(p, 0); err == nil && k > 0 {
			over = p[0].Revents&(unix.POLLRDHUP|unix.POLLHUP|unix.POLLERR) != 0
		}
	})
	return n, over
}
