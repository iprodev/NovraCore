// SPDX-License-Identifier: AGPL-3.0-or-later

package wire

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// connection is what a TCP connection sent and had, as the kernel counts
// it: every packet, those sent again and those with no data among them.
func connection(raw syscall.RawConn) (c Count, ok bool) {
	raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO); err == nil {
			c, ok = Count{PacketsUp: int(info.Txpackets), PacketsDown: int(info.Rxpackets), BytesUp: info.Txbytes, BytesDown: info.Rxbytes}, true
		}
	})
	return c, ok
}
