// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package server

import "syscall"

// diskOf is the file system dir is on.
func diskOf(dir string) Amounts {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return Amounts{}
	}
	total := int64(st.Blocks) * int64(st.Bsize)
	return Amounts{Total: total, Used: total - int64(st.Bavail)*int64(st.Bsize)}
}
