// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

const disorders = true

// outOfOrder writes first, to go through ttl routers alone, and then second, as
// far as the server. What is written goes to the network before the write
// returns, there being room for it.
func outOfOrder(c *net.TCPConn, first, second []byte, ttl int) error {
	c.SetNoDelay(true)
	raw, err := c.SyscallConn()
	if err != nil {
		return errors.Join(errNothingSent, err)
	}
	six, usual := isSix(c), 0
	cerr := raw.Control(func(fd uintptr) {
		if usual, err = ttlOf(fd, six); err == nil {
			err = setTTLOf(fd, six, ttl)
		}
	})
	if err := errors.Join(cerr, err); err != nil {
		return errors.Join(errNothingSent, err)
	}
	n, werr := c.Write(first)
	cerr = raw.Control(func(fd uintptr) { err = setTTLOf(fd, six, usual) })
	switch err := errors.Join(cerr, err); {
	case n == 0 && werr != nil:
		return errors.Join(errNothingSent, werr)
	case werr != nil || err != nil:
		return errors.Join(werr, err)
	}
	_, err = c.Write(second)
	return err
}

// ttlOf and setTTLOf are through how many routers fd's packets go.
func ttlOf(fd uintptr, six bool) (int, error) {
	if six {
		return unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS)
	}
	return unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
}

func setTTLOf(fd uintptr, six bool, ttl int) error {
	if six {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL, ttl)
}
