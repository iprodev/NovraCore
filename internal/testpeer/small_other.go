// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package testpeer

import "syscall"

// SmallPieces does nothing here.
func SmallPieces(_, _ string, _ syscall.RawConn) error { return nil }
