// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package cli

import (
	"bufio"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
)

// mapped reports whether the file at a path is one this process runs from:
// a file with that name and that inode has pages of the process mapped from
// it. An argument is not, even one that names a file.
func mapped(file string) bool {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	maps, err := os.Open("/proc/self/maps")
	if err != nil {
		return false
	}
	defer maps.Close()
	return mappedIn(bufio.NewScanner(maps), path.Base(file), uint64(stat.Ino))
}

// mappedIn looks through the lines of a maps file for a file with this
// name and inode. A line is
//
//	address perms offset dev inode pathname
//
// and the path may hold spaces.
func mappedIn(lines *bufio.Scanner, name string, inode uint64) bool {
	want := strconv.FormatUint(inode, 10)
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) < 6 || fields[4] != want {
			continue
		}
		// The path is everything from the sixth field on; what is
		// mapped from no file has a word in brackets there.
		line := lines.Text()
		if at := strings.Index(line, " /"); at >= 0 && path.Base(line[at+1:]) == name {
			return true
		}
	}
	return false
}
