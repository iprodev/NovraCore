// SPDX-License-Identifier: AGPL-3.0-or-later

// Package version says which build this is.
//
// The core's own programs are told when they are built (the Makefile does
// it):
//
//	-ldflags "-X github.com/iprodev/novracore/internal/version.Version=v1.2.3
//	          -X github.com/iprodev/novracore/internal/version.Commit=abc1234
//	          -X github.com/iprodev/novracore/internal/version.Date=2026-01-01T00:00:00Z"
//
// A program that is built on the core as a module, an app for one, is told
// nothing, and need not be: the Go toolchain writes the version of every
// module into what it builds, and the core finds its own there.
package version

import (
	"fmt"
	"runtime/debug"
)

// Build metadata. These are variables only so the linker can set them.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// module is the core's module path.
const module = "github.com/iprodev/novracore"

func init() {
	if info, ok := debug.ReadBuildInfo(); ok && Version == "dev" {
		Version = fromBuild(info)
	}
}

// fromBuild returns the version of the core in what the toolchain wrote
// down about a build, or "dev" where it says none: in a build from a
// working copy, or with a copy of the core put in the module's place.
func fromBuild(info *debug.BuildInfo) string {
	modules := append([]*debug.Module{&info.Main}, info.Deps...)
	for _, m := range modules {
		if m.Path == module && m.Replace == nil && m.Version != "" && m.Version != "(devel)" {
			return m.Version
		}
	}
	return "dev"
}

// String returns a single human-readable line describing the build,
// prefixed with the given program name: "novra v1.2.3 (commit abc1234,
// built 2026-01-01T00:00:00Z)", or "novra v1.2.3" for a build that was
// told no more than the toolchain knows.
func String(program string) string {
	if Commit == "none" {
		return program + " " + Version
	}
	return fmt.Sprintf("%s %s (commit %s, built %s)", program, Version, Commit, Date)
}
