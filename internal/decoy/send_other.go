// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package decoy

import "net"

const supported = false

func send(*net.TCPConn, []byte, []byte, int, <-chan struct{}) error { return errNothingSent }

func again(*net.TCPConn) (n int, all, ok bool) { return 0, false, false }

func standingOf(*net.TCPConn) (s standing, ok bool) { return s, false }

var mayCopy = func() bool { return false }

func goesThrough(_ int, own before) before { return own }
