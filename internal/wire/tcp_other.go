// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux && !darwin

package wire

import "syscall"

// connection: the system does not tell.
func connection(syscall.RawConn) (Count, bool) { return Count{}, false }

func taken(syscall.RawConn) uint64 { return 0 }

func owes(syscall.RawConn) bool { return false }
