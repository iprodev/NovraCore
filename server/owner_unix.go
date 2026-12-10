// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package server

import (
	"os"
	"syscall"
)

// ownerOf returns the owner of a file, or -1s where it cannot be told.
func ownerOf(fi os.FileInfo) (uid, gid int) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), int(st.Gid)
	}
	return -1, -1
}
