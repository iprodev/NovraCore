// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package decoy

import (
	"net"
	"syscall"
)

const supported = false

func send(*net.TCPConn, []byte, []byte, int, <-chan struct{}) error { return errNothingSent }

func again(*net.TCPConn) (n int, all, ok bool) { return 0, false, false }

func standingOf(*net.TCPConn) (s standing, ok bool) { return s, false }

func ttlControl(int, func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	return nil
}
