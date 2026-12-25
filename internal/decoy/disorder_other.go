// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !linux && !windows && !darwin

package decoy

import "net"

const disorders = false

func outOfOrder(*net.TCPConn, []byte, []byte) error { return errNothingSent }
