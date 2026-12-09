// SPDX-License-Identifier: AGPL-3.0-or-later

// Package dnswire carries a stream of datagrams inside DNS queries and
// responses, in both directions, under a tunnel zone such as t.example.com.
//
// Upstream data rides in the query name, base32-encoded; downstream data
// rides in a TXT answer. Because a server can only speak when spoken to, the
// client keeps queries in flight by polling.
//
// Two wire profiles are implemented: Native, Novra's own compact format, and
// Compat, which is byte-compatible with dnstt. See docs/ARCHITECTURE.md,
// section 7.
//
// The client side is a net.PacketConn (ClientConn) on top of any link that
// moves DNS messages to a resolver. The server side (Server) answers DNS
// queries on a net.PacketConn and exposes the tunnelled datagrams of all
// clients as another net.PacketConn, addressed by client ID.
package dnswire
