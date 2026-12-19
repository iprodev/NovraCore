// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package hostdns

// systemResolvers returns none: elsewhere a file names them.
func systemResolvers() []string { return nil }
