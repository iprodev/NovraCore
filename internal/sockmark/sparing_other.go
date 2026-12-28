// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package sockmark

import "syscall"

// spare does nothing where the system cannot be told.
func spare(syscall.RawConn, bool) {}
