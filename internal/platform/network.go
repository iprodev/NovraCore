// SPDX-License-Identifier: AGPL-3.0-or-later

// Package platform holds what differs from one operating system to the
// next, behind functions that mean the same on all of them.
package platform

import (
	"net"
	"net/netip"

	"github.com/iprodev/novracore/internal/sockmark"
)

// NetworkID names the network the device reaches the internet through, as
// well as that can be told without asking anything of the system that
// needs a permission: by the address the device has there. It is what the
// engine files its memory of which chain connects under.
//
// The name is a hint. Two home networks that hand out the same private
// addresses share it, and a mobile network that hands out a new range every
// time has many; the engine's memory falls back on what connected last
// anywhere, and a wrong guess costs one attempt. It returns "" when the
// device has no route out.
//
// Nothing is sent: a datagram socket is pointed at a public address and
// asked which local address it would send from. The socket is one of the
// engine's own, so that with a tunnel device up the answer is still the
// network under the tunnel, not the device.
func NetworkID() string {
	for _, probe := range []struct{ network, to string }{
		{"udp4", "192.0.2.1:9"},     // TEST-NET-1: routed like any public address, and nobody's
		{"udp6", "[2001:db8::1]:9"}, // the documentation prefix
	} {
		conn, err := sockmark.Dialer().Dial(probe.network, probe.to)
		if err != nil {
			continue
		}
		local, ok := conn.LocalAddr().(*net.UDPAddr)
		conn.Close()
		if !ok {
			continue
		}
		if id := networkOf(local.AddrPort().Addr()); id != "" {
			return id
		}
	}
	return ""
}

// networkOf names the network of a local address: the /24 an IPv4 address
// is in, the /64 of an IPv6 one.
func networkOf(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() {
		return ""
	}
	bits := 64
	if ip.Is4() {
		bits = 24
	}
	prefix, err := ip.Prefix(bits)
	if err != nil {
		return ""
	}
	return prefix.String()
}
