// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// packetsCounted: how many packets a connection carries comes out as on a network.
const packetsCounted = true

// smallPackets has the connections of a listener go in packets as large as a network's, and
// not in the 64 KB of the machine's own.
func smallPackets(_, _ string, c syscall.RawConn) error {
	var err error
	if e := c.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, 1400) }); e != nil {
		return e
	}
	return err
}
