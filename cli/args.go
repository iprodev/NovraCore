// SPDX-License-Identifier: AGPL-3.0-or-later

package cli

import (
	"os"
	"path"
	"runtime"
)

// Args returns the arguments the program was started with, without its
// name.
//
// That is not always everything after the first word. Android does not let
// an app run a file it downloaded, so a terminal app there may start such a
// program through the system's linker: "linker64 PROGRAM ARGUMENTS". The C
// library hides this from the programs that use it. A Go program without
// the C library sees the command line as the kernel made it, with its own
// file before its arguments, and would take that for its first argument.
func Args() []string {
	exe := ""
	if runtime.GOOS == "android" {
		// What the kernel started: this program, or the linker.
		exe, _ = os.Readlink("/proc/self/exe")
	}
	return arguments(os.Args, exe, runtime.GOOS == "android", mapped)
}

// arguments returns the arguments in a command line. On Android the word
// after the first is left out when it is this program's own file, which is
// how a start through the linker shows: exe, what the kernel started, is
// the linker then, if it could be found out at all, and isSelf reports
// whether a path is the file this program was loaded from.
func arguments(argv []string, exe string, android bool, isSelf func(string) bool) []string {
	if len(argv) < 2 {
		return nil
	}
	if android && (exe == "" || isLinker(exe)) && isSelf(argv[1]) {
		return argv[2:]
	}
	return argv[1:]
}

// isLinker reports whether a path is Android's linker, by its name.
func isLinker(exe string) bool {
	base := path.Base(exe)
	return base == "linker64" || base == "linker"
}
