// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package decoy

import (
	"golang.org/x/sys/unix"
)

// writeUrgent sends b, its last byte marked urgent.
func writeUrgent(fd uintptr, b []byte) (int, error) {
	return unix.SendmsgN(int(fd), b, nil, nil, unix.MSG_OOB)
}

func wouldWait(err error) bool { return err == unix.EAGAIN || err == unix.EINTR }
