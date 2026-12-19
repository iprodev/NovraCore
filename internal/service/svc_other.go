// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package service

// UnderServiceManager reports whether the program was started by
// Windows' service manager: never here.
func UnderServiceManager() bool { return false }

// RunUnderServiceManager is for Windows alone.
func RunUnderServiceManager([]string, string) error { return ErrNoInstall }
