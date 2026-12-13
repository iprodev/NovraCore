// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package server

import "golang.org/x/sys/unix"

// setCongestion asks for the congestion control name on the socket fd;
// the connections a listener accepts have its.
func setCongestion(fd uintptr, name string) error {
	return unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, name)
}
