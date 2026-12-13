// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux

package server

import "errors"

// setCongestion: only Linux lets a program choose.
func setCongestion(uintptr, string) error {
	return errors.ErrUnsupported
}
