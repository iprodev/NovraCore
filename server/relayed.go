// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"net"
	"net/netip"
	"sync"
)

// relayed are the clients of this server's own TURN ways, by the relay
// each was given. A WebRTC way reached through one of them hears the
// relay, which is this machine: it asks here who is behind it, so that
// who is online and what reports say are of the client, not of the
// server itself.
type relayed struct {
	mu     sync.Mutex
	byPort map[uint16]relayedClient // a relay's port: its client
	ports  map[string]uint16        // an allocation: its relay's port
}

// relayedClient is a client behind a relay, and the address the relay
// was told at.
type relayedClient struct {
	client netip.AddrPort
	told   netip.Addr
}

func allocationKey(src, dst net.Addr, protocol string) string {
	return protocol + " " + src.String() + " " + dst.String()
}

// created tells that a client (src, through dst) was given relay.
func (r *relayed) created(src, dst net.Addr, protocol string, relay net.Addr) {
	client, ok := addrPortOf(src)
	at, _ := addrPortOf(relay)
	if !ok || at.Port() == 0 {
		return
	}
	port := at.Port()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byPort == nil {
		r.byPort, r.ports = map[uint16]relayedClient{}, map[string]uint16{}
	}
	r.byPort[port] = relayedClient{client: client, told: at.Addr()}
	r.ports[allocationKey(src, dst, protocol)] = port
}

// deleted tells that a client's relay is gone.
func (r *relayed) deleted(src, dst net.Addr, protocol string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := allocationKey(src, dst, protocol)
	if port, ok := r.ports[k]; ok {
		delete(r.ports, k)
		delete(r.byPort, port)
	}
}

// behind returns the client a relay of this machine relays for, where
// from is one: a port one of the relays has, at the address the relay
// was told at or another of this machine's (behind a NAT, its packets
// come back from the address the world knows).
func (r *relayed) behind(from net.Addr, local func(netip.Addr) bool) (netip.AddrPort, bool) {
	ap, ok := addrPortOf(from)
	if !ok {
		return netip.AddrPort{}, false
	}
	r.mu.Lock()
	c, ok := r.byPort[ap.Port()]
	r.mu.Unlock()
	if !ok || (ap.Addr() != c.told && !local(ap.Addr())) {
		return netip.AddrPort{}, false
	}
	return c.client, true
}

// isLocal tells whether ip is one of this machine's addresses.
func isLocal(ip netip.Addr) bool {
	if ip.IsLoopback() {
		return true
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if x, ok := netip.AddrFromSlice(n.IP); ok && x.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	if a == nil {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, false
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}

// behindConn is a channel through one of this machine's relays, with its
// client's address as the address it comes from.
type behindConn struct {
	net.Conn
	client net.Addr
}

func (c behindConn) RemoteAddr() net.Addr { return c.client }
