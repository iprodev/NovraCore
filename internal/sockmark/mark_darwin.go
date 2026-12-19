// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// control binds a socket to the interface the engine's traffic goes out
// of, while there is one (SetInterface). The socket is given both
// families' options, and one of them has to hold: a socket of both
// families takes the IPv6 one for all it sends.
func control(network, address string, c syscall.RawConn) error {
	index := boundTo(address)
	if index == 0 {
		return nil
	}
	var e4, e6 error
	if err := c.Control(func(fd uintptr) {
		e6 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
		e4 = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
	}); err != nil {
		return err
	}
	return either(network, e4, e6)
}
