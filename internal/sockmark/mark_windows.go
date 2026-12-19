// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"encoding/binary"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The options that send a socket's packets out of one interface: for
// IPv4 the index in network order, for IPv6 as it is (ws2ipdef.h).
const (
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

// control binds a socket to the interface the engine's traffic goes out
// of, while there is one (SetInterface). The socket is given both
// families' options, and one of them has to hold.
func control(network, address string, c syscall.RawConn) error {
	index := boundTo(address)
	if index == 0 {
		return nil
	}
	var e4, e6 error
	if err := c.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		var be [4]byte
		binary.BigEndian.PutUint32(be[:], uint32(index))
		v4 := *(*uint32)(unsafe.Pointer(&be[0]))
		e6 = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, ipv6UnicastIF, index)
		e4 = windows.SetsockoptInt(h, windows.IPPROTO_IP, ipUnicastIF, int(v4))
	}); err != nil {
		return err
	}
	return either(network, e4, e6)
}
