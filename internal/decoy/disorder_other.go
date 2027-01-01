// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux && !darwin

package decoy

import "net"

// Windows is one: what was lost it sends again with what follows it, as much as a
// packet holds, and so the name whole.
const disorders = false

func outOfOrder(*net.TCPConn, []byte, []byte, int) error { return errNothingSent }
