// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"golang.org/x/sys/windows"
)

// msgOOB is Winsock's MSG_OOB.
const msgOOB = 1

// writeUrgent sends b, its last byte marked urgent.
func writeUrgent(fd uintptr, b []byte) (int, error) {
	buf := windows.WSABuf{Len: uint32(len(b)), Buf: &b[0]}
	var n uint32
	err := windows.WSASend(windows.Handle(fd), &buf, 1, &n, msgOOB, nil, nil)
	return int(n), err
}

func wouldWait(err error) bool { return err == windows.WSAEWOULDBLOCK || err == windows.WSAEINTR }
