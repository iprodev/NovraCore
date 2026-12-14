// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !android

package server

import (
	"log/slog"
	"net"
	"net/netip"

	"github.com/pion/logging"
	"github.com/pion/turn/v4"
)

// turnInbound is a TURN relay (pion's) on one port, over UDP and TCP, for
// the WebRTC ways that name it: this server's, or another's. It takes the
// credentials made with the way's secret, and relays only to this
// machine's own addresses and the peers the way names.
type turnInbound struct {
	server *turn.Server
}

func newTURNInbound(in Inbound, f *File, pc net.PacketConn, ln net.Listener, log *slog.Logger) (*turnInbound, error) {
	a, err := in.address()
	if err != nil {
		return nil, err
	}
	relayIP := net.IPv4zero
	if ip, ok := a.IP(); ok {
		relayIP = ip.AsSlice()
	} else if ips, err := net.LookupIP(a.Host()); err == nil && len(ips) > 0 {
		relayIP = ips[0]
	}
	allowed := peersOf(in, f)
	permit := func(_ net.Addr, peer net.IP) bool {
		ip, ok := netip.AddrFromSlice(peer)
		if !ok {
			return false
		}
		ip = ip.Unmap()
		for _, p := range allowed {
			if p.Contains(ip) {
				return true
			}
		}
		log.Debug("a relay to a peer not allowed", "peer", ip.String())
		return false
	}
	gen := func() turn.RelayAddressGenerator {
		first, last, _ := parseRelayPorts(in.Ports)
		if first != 0 {
			return &turn.RelayAddressGeneratorPortRange{RelayAddress: relayIP, Address: "0.0.0.0", MinPort: first, MaxPort: last}
		}
		return &turn.RelayAddressGeneratorStatic{RelayAddress: relayIP, Address: "0.0.0.0"}
	}
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelDisabled
	s, err := turn.NewServer(turn.ServerConfig{
		Realm:             a.Host(),
		AuthHandler:       turn.LongTermTURNRESTAuthHandler(in.Secret, nil),
		LoggerFactory:     lf,
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: gen(), PermissionHandler: permit}},
		ListenerConfigs:   []turn.ListenerConfig{{Listener: ln, RelayAddressGenerator: gen(), PermissionHandler: permit}},
	})
	if err != nil {
		return nil, err
	}
	return &turnInbound{server: s}, nil
}
