// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package transport

import "syscall"

// waits is how much came on a socket that was not read yet: not known here. What an
// application says through the device's own stack is, on every system.
func waits(syscall.RawConn) (n int, over bool) { return -1, false }
