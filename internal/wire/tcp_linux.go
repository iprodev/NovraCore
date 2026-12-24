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
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			c, ok = Count{PacketsUp: int(info.Segs_out), PacketsDown: int(info.Segs_in), BytesUp: max(info.Bytes_sent, info.Bytes_acked), BytesDown: info.Bytes_received}, true
		}
	})
	return c, ok
}
