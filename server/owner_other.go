// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package server

import "os"

// ownerOf returns -1s: files here have no owner to keep.
func ownerOf(os.FileInfo) (uid, gid int) { return -1, -1 }
