// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !android

package server

import (
	"log/slog"
	"net"
	"net/netip"

	"github.com/pion/logging"
	"github.com/pion/transport/v4/stdnet"
	"github.com/pion/turn/v4"
)

// keptNet is the system's network, whose UDP sockets keep is told of as they are
// opened.
type keptNet struct {
	*stdnet.Net
	keep func(*net.UDPConn) error
}

func (n *keptNet) ListenPacket(network, address string) (net.PacketConn, error) {
	pc, err := n.Net.ListenPacket(network, address)
	if err != nil {
		return nil, err
	}
	if c, ok := pc.(*net.UDPConn); ok {
		if err := n.keep(c); err != nil {
			pc.Close()
			return nil, err
		}
	}
	return pc, nil
}

// turnInbound is a TURN relay (pion's) on one port, over UDP and TCP, for
// the WebRTC ways that name it: this server's, or another's. It takes the
// credentials made with the way's secret, and relays only to this
// machine's own addresses and the peers the way names.
type turnInbound struct {
	server *turn.Server
}

// newTURNInbound returns one; keep is told of each socket it opens for a client of
// its (udpfrag.Sockets).
func newTURNInbound(in Inbound, f *File, pc net.PacketConn, ln net.Listener, clients *relayed, keep func(*net.UDPConn) error, log *slog.Logger) (*turnInbound, error) {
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
	system, err := stdnet.NewNet()
	if err != nil {
		return nil, err
	}
	kept := &keptNet{Net: system, keep: keep}
	gen := func() turn.RelayAddressGenerator {
		first, last, _ := parseRelayPorts(in.Ports)
		if first != 0 {
			return &turn.RelayAddressGeneratorPortRange{RelayAddress: relayIP, Address: relayOn, MinPort: first, MaxPort: last, Net: kept}
		}
		return &turn.RelayAddressGeneratorStatic{RelayAddress: relayIP, Address: relayOn, Net: kept}
	}
	s, err := turnServer(a.Host(), in.Secret, pc, ln, gen, permit, clients)
	if err != nil {
		return nil, err
	}
	return &turnInbound{server: s}, nil
}

// turnServer is pion's server of realm for those who come to pc and to ln with
// credentials made with secret, with a relay of gen's each, to the peers that
// permit takes; it keeps clients told.
func turnServer(realm, secret string, pc net.PacketConn, ln net.Listener, gen func() turn.RelayAddressGenerator, permit turn.PermissionHandler, clients *relayed) (*turn.Server, error) {
	lf := logging.NewDefaultLoggerFactory()
	lf.DefaultLogLevel = logging.LogLevelDisabled
	k := &keeper{key: turn.LongTermTURNRESTAuthHandler(secret, lf.NewLogger("turn"))}
	return turn.NewServer(turn.ServerConfig{
		Realm:              realm,
		AuthHandler:        turn.LongTermTURNRESTAuthHandler(secret, nil),
		LoggerFactory:      lf,
		ChannelBindTimeout: channelsLast,
		PacketConnConfigs:  []turn.PacketConnConfig{{PacketConn: &keptPackets{PacketConn: pc, renewer: renewer{keeper: k}}, RelayAddressGenerator: gen(), PermissionHandler: permit}},
		ListenerConfigs:    []turn.ListenerConfig{{Listener: &keptListener{ln, k}, RelayAddressGenerator: gen(), PermissionHandler: permit}},
		EventHandler: turn.EventHandler{
			OnAllocationCreated: func(src, dst net.Addr, protocol, user, realm string, relay net.Addr, _ int) {
				k.created(src, dst, user, realm)
				clients.created(src, dst, protocol, relay)
			},
			OnAllocationDeleted: func(src, dst net.Addr, protocol, _, _ string) {
				k.deleted(src, dst)
				clients.deleted(src, dst, protocol)
			},
		},
	})
}
