// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// control marks a socket before it is connected or bound. Setting a mark
// needs the right to administer the network; so does the device the mark
// is for, and a mark is only set while there is one.
func control(_, _ string, c syscall.RawConn) error {
	m := mark.Load()
	if m == 0 {
		return nil
	}
	var failed error
	if err := c.Control(func(fd uintptr) {
		failed = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(m))
	}); err != nil {
		return err
	}
	return failed
}
