// SPDX-License-Identifier: AGPL-3.0-or-later

// Package version holds build metadata injected at link time.
//
// Release builds set the variables with:
//
//	-ldflags "-X github.com/iprodev/novracore/internal/version.Version=v1.2.3
//	          -X github.com/iprodev/novracore/internal/version.Commit=abc1234
//	          -X github.com/iprodev/novracore/internal/version.Date=2026-01-01T00:00:00Z"
package version

import "fmt"

// Build metadata. These are variables only so the linker can set them.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a single human-readable line describing the build,
// prefixed with the given program name.
func String(program string) string {
	return fmt.Sprintf("%s %s (commit %s, built %s)", program, Version, Commit, Date)
}
