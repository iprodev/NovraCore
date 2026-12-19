// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux && !darwin && !windows

package sockmark

import "syscall"

// control does nothing where sockets have no marks.
func control(_, _ string, _ syscall.RawConn) error { return nil }
