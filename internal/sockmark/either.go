// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build darwin || windows

package sockmark

import "strings"

// either says whether a socket is bound, from what setting each family's
// option gave: a socket of one family needs its own, one of both either.
func either(network string, e4, e6 error) error {
	switch {
	case strings.HasSuffix(network, "4"):
		return e4
	case strings.HasSuffix(network, "6"):
		return e6
	case e4 == nil || e6 == nil:
		return nil
	}
	return e4
}
