// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import "strings"

// Capability describes what a stage offers to the stage above it.
type Capability uint8

const (
	// CapStream: reliable streams to any destination (StreamDialer).
	CapStream Capability = 1 << iota
	// CapDatagram: datagrams to any destination (PacketDialer).
	CapDatagram
	// CapLink: a datagram path to the stage's one fixed peer (Linker),
	// for example a resolver pool or a tunnel server.
	CapLink
	// CapTunnel: reliable streams to the stage's one fixed peer
	// (Tunneler), for example an encrypted session to a Novra server.
	CapTunnel
)

// capabilityNames lists every capability in bit order, for String.
var capabilityNames = []struct {
	c    Capability
	name string
}{
	{CapStream, "stream"},
	{CapDatagram, "datagram"},
	{CapLink, "link"},
	{CapTunnel, "tunnel"},
}

// Has reports whether c includes every capability in want.
func (c Capability) Has(want Capability) bool { return c&want == want }

// String returns the capabilities joined by "|", or "none".
func (c Capability) String() string {
	var parts []string
	for _, n := range capabilityNames {
		if c.Has(n.c) {
			parts = append(parts, n.name)
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}
