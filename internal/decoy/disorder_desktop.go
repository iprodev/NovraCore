// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build windows || darwin

package decoy

import (
	"errors"
	"net"
)

// outOfOrder writes first, to go through one router alone, and then second, as
// far as the server. What is written goes to the network before the write
// returns, there being room for it (disorder_desktop_test.go).
func outOfOrder(c *net.TCPConn, first, second []byte) error {
	c.SetNoDelay(true)
	raw, err := c.SyscallConn()
	if err != nil {
		return errors.Join(errNothingSent, err)
	}
	six, usual := isSix(c), 0
	cerr := raw.Control(func(fd uintptr) {
		if usual, err = ttlOf(fd, six); err == nil {
			err = setTTLOf(fd, six, 1)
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
