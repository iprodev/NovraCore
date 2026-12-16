// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package transport

import (
	"errors"
	"syscall"
)

const canWaitReadable = true

// waitReadable returns when the socket has something to read or has
// ended, or with the error it failed with: it looks without taking
// (MSG_PEEK), so that what is there stays for the read that follows, and
// waits on the system's poller otherwise. Looking takes a pending error
// (a reset) from the socket, so it is returned here, as the read would
// not see it again.
func waitReadable(raw syscall.RawConn) error {
	var one [1]byte
	var failed error
	err := raw.Read(func(fd uintptr) bool {
		_, _, err := syscall.Recvfrom(int(fd), one[:], syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		switch {
		case err == nil:
		case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EWOULDBLOCK), errors.Is(err, syscall.EINTR):
			return false
		default:
			failed = err
		}
		return true
	})
	if err != nil {
		return err
	}
	return failed
}
