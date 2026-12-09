// SPDX-License-Identifier: AGPL-3.0-or-later

package version

import (
	"runtime/debug"
	"testing"
)

func TestFromBuild(t *testing.T) {
	core := func(version string) *debug.Module { return &debug.Module{Path: module, Version: version} }
	other := &debug.Module{Path: "example.com/other", Version: "v9.9.9"}
	tests := []struct {
		name string
		info debug.BuildInfo
		want string
	}{
		{"a program built on the core", debug.BuildInfo{Main: *other, Deps: []*debug.Module{other, core("v1.2.3")}}, "v1.2.3"},
		{"between two releases", debug.BuildInfo{Main: *other, Deps: []*debug.Module{core("v0.0.0-20261209101749-be5fbca6d08c")}}, "v0.0.0-20261209101749-be5fbca6d08c"},
		{"the core's own program, installed at a version", debug.BuildInfo{Main: *core("v1.2.3")}, "v1.2.3"},
		{"the core's own program, from a working copy", debug.BuildInfo{Main: *core("(devel)")}, "dev"},
		{"a copy of the core in the module's place", debug.BuildInfo{Main: *other, Deps: []*debug.Module{
			{Path: module, Version: "v1.2.3", Replace: &debug.Module{Path: "../novracore"}},
		}}, "dev"},
		{"nothing of the core", debug.BuildInfo{Main: *other, Deps: []*debug.Module{other}}, "dev"},
	}
	for _, tt := range tests {
		if got := fromBuild(&tt.info); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestString(t *testing.T) {
	defer func(v, c, d string) { Version, Commit, Date = v, c, d }(Version, Commit, Date)
	Version, Commit, Date = "v1.2.3", "abc1234", "2026-01-01T00:00:00Z"
	if got, want := String("novra"), "novra v1.2.3 (commit abc1234, built 2026-01-01T00:00:00Z)"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
	Commit, Date = "none", "unknown"
	if got, want := String("novra"), "novra v1.2.3"; got != want {
		t.Errorf("String = %q, want %q", got, want)
	}
}
