// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package cli

// mapped reports whether the file at a path is one this process runs from.
// Only Android needs to know, and Android is Linux.
func mapped(string) bool { return false }
