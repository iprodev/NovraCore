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
			c.Passed = c.PacketsDown + max(c.PacketsUp-int(info.Txretransmitpackets), 0)
		}
	})
	return c, ok
}

// taken goes by the packets that come from the far end of a TCP connection: the
// system does not tell how much of what was sent they say was taken.
func taken(raw syscall.RawConn) uint64 {
	c, _ := connection(raw)
	return uint64(c.PacketsDown) * packetTakes
}

// owes reports whether something that went on a TCP connection was not taken yet.
func owes(raw syscall.RawConn) (yes bool) {
	raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPConnectionInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO); err == nil {
			yes = info.Snd_sbbytes > 0
		}
	})
	return yes
}
