// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build android

package server

import (
	"errors"
	"log/slog"
	"net"
)

// turnInbound is not served on Android: the TURN server's library reads
// the network interfaces by a way Android builds cannot link.
type turnInbound struct {
	server interface{ Close() error }
}

func newTURNInbound(Inbound, *File, net.PacketConn, net.Listener, *relayed, func(*net.UDPConn) error, *slog.Logger) (*turnInbound, error) {
	return nil, errors.New("TURN ways are not served on Android")
}
