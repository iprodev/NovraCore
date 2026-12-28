// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package server

import "syscall"

// segmentsOf is for Linux alone.
func segmentsOf(int) func(network, address string, c syscall.RawConn) error { return nil }
