// SPDX-License-Identifier: AGPL-3.0-or-later

package version

import "golang.org/x/sys/unix"

// Kernel is the system's kernel and its version, "Linux 4.14.190": what a socket can do is a
// matter of that, a phone's being of the year it was made. "" on any other system.
func Kernel() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Sysname[:]) + " " + unix.ByteSliceToString(u.Release[:])
}
