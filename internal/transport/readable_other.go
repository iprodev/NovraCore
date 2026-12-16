// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package transport

import "syscall"

const canWaitReadable = false

func waitReadable(syscall.RawConn) error { return nil }
