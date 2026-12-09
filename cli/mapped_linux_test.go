// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package cli

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMapped(t *testing.T) {
	// The file this test runs from is mapped; so it is under another
	// path to it. Nothing else is.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !mapped(self) {
		t.Errorf("%s is not found among the files this process runs from", self)
	}
	dir := t.TempDir()
	link := filepath.Join(dir, filepath.Base(self))
	if err := os.Symlink(self, link); err != nil {
		t.Fatal(err)
	}
	if !mapped(link) {
		t.Error("the same file under another path is not found")
	}
	// A copy has the name and not the inode; a link under another name
	// has the inode and not the name, which is as far as this goes wrong
	// in the careful direction.
	other := filepath.Join(dir, "profile.json")
	if err := os.WriteFile(other, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{other, dir, filepath.Join(dir, "missing"), "warp", "connect", "", "/proc/self/maps"} {
		if mapped(file) {
			t.Errorf("%q is taken for the file this process runs from", file)
		}
	}
}

func TestMappedIn(t *testing.T) {
	const maps = `5d3c9a400000-5d3c9a5f2000 r--p 00000000 fd:03 264231                     /data/data/com.termux/files/home/novra-android-arm64
5d3c9a5f2000-5d3c9ad00000 r-xp 001f2000 fd:03 264231                     /data/data/com.termux/files/home/novra-android-arm64
7b0c0d2000-7b0c0f4000 r--p 00000000 07:38 28                             /apex/com.android.runtime/bin/linker64
7b0c200000-7b0c400000 rw-p 00000000 00:00 0                              [anon:libc_malloc]
7b0d000000-7b0d001000 r--p 00000000 fd:03 77                             /data/data/com.termux/files/home/my files/novra copy
7ffd1c000000-7ffd1c021000 rw-p 00000000 00:00 0                          [stack]
`
	for name, c := range map[string]struct {
		file  string
		inode uint64
		want  bool
	}{
		"the program":                  {"novra-android-arm64", 264231, true},
		"the linker":                   {"linker64", 28, true},
		"a path with spaces":           {"novra copy", 77, true},
		"the name with another inode":  {"novra-android-arm64", 264232, false},
		"the inode with another name":  {"novra", 264231, false},
		"an inode that is part of one": {"novra-android-arm64", 26423, false},
		"what has no file":             {"[stack]", 0, false},
	} {
		if got := mappedIn(bufio.NewScanner(strings.NewReader(maps)), c.file, c.inode); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
