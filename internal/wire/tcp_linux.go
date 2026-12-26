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
			c.Passed = c.PacketsDown + max(c.PacketsUp-int(info.Total_retrans)-int(info.Unacked), 0)
		}
	})
	return c, ok
}

// taken is how much the far end of a TCP connection took of what it was sent, and
// sent itself, each byte once: its answers to being asked whether it takes more
// are nothing of either.
func taken(raw syscall.RawConn) (n uint64) {
	raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			n = info.Bytes_acked + info.Bytes_received
		}
	})
	return n
}

// owes reports whether something that went on a TCP connection was not taken yet.
func owes(raw syscall.RawConn) (yes bool) {
	raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			yes = info.Unacked > 0
		}
	})
	return yes
}
