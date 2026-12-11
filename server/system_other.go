// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package server

// diskOf is not known here.
func diskOf(string) Amounts { return Amounts{} }
