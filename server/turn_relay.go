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

func newTURNInbound(in Inbound, f *File, pc net.PacketConn, ln net.Listener, clients *relayed, log *slog.Logger) (*turnInbound, error) {
	a, err := in.address()
	if err != nil {
		return nil, err
	}
	relayIP, relayOn := relayAddressOf(a, net.LookupIP)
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
			return &turn.RelayAddressGeneratorPortRange{RelayAddress: relayIP, Address: relayOn, MinPort: first, MaxPort: last}
		}
		return &turn.RelayAddressGeneratorStatic{RelayAddress: relayIP, Address: relayOn}
	}
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelDisabled
	s, err := turn.NewServer(turn.ServerConfig{
		Realm:             a.Host(),
		AuthHandler:       turn.LongTermTURNRESTAuthHandler(in.Secret, nil),
		LoggerFactory:     lf,
		PacketConnConfigs: []turn.PacketConnConfig{{PacketConn: pc, RelayAddressGenerator: gen(), PermissionHandler: permit}},
		ListenerConfigs:   []turn.ListenerConfig{{Listener: ln, RelayAddressGenerator: gen(), PermissionHandler: permit}},
		EventHandler: turn.EventHandler{
			OnAllocationCreated: func(src, dst net.Addr, protocol, _, _ string, relay net.Addr, _ int) {
				clients.created(src, dst, protocol, relay)
			},
			OnAllocationDeleted: func(src, dst net.Addr, protocol, _, _ string) { clients.deleted(src, dst, protocol) },
		},
	})
	if err != nil {
		return nil, err
	}
	return &turnInbound{server: s}, nil
}
