// SPDX-License-Identifier: AGPL-3.0-or-later

package cli

import (
	"reflect"
	"testing"
)

func TestArguments(t *testing.T) {
	const self = "/data/data/com.termux/files/home/novra-android-arm64"
	isSelf := func(p string) bool { return p == self }
	for name, c := range map[string]struct {
		argv    []string
		exe     string
		android bool
		want    []string
	}{
		"started as usual": {[]string{"./novra", "warp", "register"}, "", false, []string{"warp", "register"}},
		"started as usual on Android": {[]string{"./novra", "warp", "register", "-masque"}, self, true,
			[]string{"warp", "register", "-masque"}},
		// Through the linker the kernel's command line has the
		// program's file before its arguments, whatever the first word
		// is: the linker, or the name that was typed.
		"through the linker": {[]string{"/system/bin/linker64", self, "warp", "register"}, "/system/bin/linker64", true,
			[]string{"warp", "register"}},
		"through the linker under the name typed": {[]string{"./novra-android-arm64", self, "connect", "-v", "novra://x"},
			"/apex/com.android.runtime/bin/linker64", true, []string{"connect", "-v", "novra://x"}},
		"through the 32-bit linker":           {[]string{"x", self, "version"}, "/system/bin/linker", true, []string{"version"}},
		"through the linker, nothing after":   {[]string{"x", self}, "/system/bin/linker64", true, []string{}},
		"what the kernel started is not told": {[]string{"x", self, "version"}, "", true, []string{"version"}},
		// A first argument that is some other file is an argument,
		// through the linker or not, and the program's own file is an
		// argument where there is no linker to have put it there.
		"a file as the first argument":     {[]string{"novra", "/sdcard/profile.json"}, "/system/bin/linker64", true, []string{"/sdcard/profile.json"}},
		"its own file, started as usual":   {[]string{"novra", self, "x"}, self, true, []string{self, "x"}},
		"its own file, not on Android":     {[]string{"novra", self, "x"}, "/system/bin/linker64", false, []string{self, "x"}},
		"no arguments":                     {[]string{"novra"}, "", true, nil},
		"not even a name":                  {nil, "", true, nil},
		"through the linker, no arguments": {[]string{"linker64"}, "/system/bin/linker64", true, nil},
	} {
		if got := arguments(c.argv, c.exe, c.android, isSelf); !reflect.DeepEqual(got, c.want) && (len(got) != 0 || len(c.want) != 0) {
			t.Errorf("%s: %q", name, got)
		}
	}
}
