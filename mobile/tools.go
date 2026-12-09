// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build tools

package mobile

// gomobile makes the binding with code from this module's own copy of its
// library, so the library has to be one of the module's requirements. It
// is not part of what is built.
import _ "golang.org/x/mobile/bind"
