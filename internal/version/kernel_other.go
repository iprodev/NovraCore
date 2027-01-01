// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package version

// Kernel is known of Linux alone.
func Kernel() string { return "" }
