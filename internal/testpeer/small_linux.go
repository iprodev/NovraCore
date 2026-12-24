// SPDX-License-Identifier: AGPL-3.0-or-later

package testpeer

import "syscall"

// SmallPieces, a net.ListenConfig's Control, has the connections a listener
// takes go in pieces as small as on a real line: the system then keeps as
// little of what is sent on one, too, as it does there, and not megabytes, as
// on the loopback.
func SmallPieces(_, _ string, c syscall.RawConn) (err error) {
	if cerr := c.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_MAXSEG, 1400)
	}); cerr != nil {
		return cerr
	}
	return err
}
