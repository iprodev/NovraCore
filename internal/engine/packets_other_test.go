// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package engine

import "syscall"

const packetsCounted = false

func smallPackets(_, _ string, _ syscall.RawConn) error { return nil }
