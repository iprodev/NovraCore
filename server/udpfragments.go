// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"net"
)

// What File.UDPFragmentation may be.
const (
	UDPFragmentsAllow = "allow"
	UDPFragmentsNever = "never"
)

// UDPFragmentation is whether UDP datagrams may leave the server in fragments,
// "allow" or "never" (File.UDPFragmentation).
type UDPFragmentation struct {
	UDPFragmentation string `json:"udp_fragmentation"`
}

// UDPFragmentation is what holds now.
func (s *Server) UDPFragmentation() UDPFragmentation {
	if s.File().UDPFragmentation == UDPFragmentsNever {
		return UDPFragmentation{UDPFragmentsNever}
	}
	return UDPFragmentation{UDPFragmentsAllow}
}

// SetUDPFragmentation has the server's sockets go by u from now on, those that are
// open too, and writes it to the file.
func (s *Server) SetUDPFragmentation(u UDPFragmentation) error {
	switch u.UDPFragmentation {
	case UDPFragmentsAllow:
		u.UDPFragmentation = ""
	case UDPFragmentsNever:
	default:
		return badRequest("udp_fragmentation: %q: want %s or %s", u.UDPFragmentation, UDPFragmentsAllow, UDPFragmentsNever)
	}
	_, err := s.change(func(f *File) error {
		f.UDPFragmentation = u.UDPFragmentation
		return nil
	})
	return err
}

// listenUDP opens a UDP socket for a way in, which goes by whether datagrams may be
// sent in fragments. Whatever answers on it has to do so from the address it was asked at:
// QUIC's library sees to that, all else goes by udpsrc.
func (s *Server) listenUDP(ctx context.Context, address string) (*net.UDPConn, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", address)
	if err != nil {
		return nil, err
	}
	c := pc.(*net.UDPConn)
	if err := s.udp.Keep(c); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}
