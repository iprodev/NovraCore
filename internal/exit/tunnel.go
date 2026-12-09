// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exit holds the top stages of a chain: the ones that decide who
// finally talks to the internet.
package exit

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/iprodev/novracore/internal/relay"
	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// Stage names in profiles.
const (
	RelayName  = "relay"
	SOCKS5Name = "socks5"
)

// RelaySpec registers the relay exit: the Novra server connects, and
// exchanges datagrams, on the client's behalf.
var RelaySpec = transport.Spec{
	Kind:     transport.KindExit,
	Name:     RelayName,
	Requires: transport.CapTunnel,
	Provides: transport.CapStream | transport.CapDatagram,
	New:      newTunnelExit(RelayName, relay.Connect, relay.Packet),
}

// SOCKS5Spec registers the SOCKS5 exit: the far end of the tunnel is a
// SOCKS5 proxy, as with a dnstt server forwarding to one.
var SOCKS5Spec = transport.Spec{
	Kind:     transport.KindExit,
	Name:     SOCKS5Name,
	Requires: transport.CapTunnel,
	Provides: transport.CapStream,
	New:      newTunnelExit(SOCKS5Name, socks5.Connect, nil),
}

// handshakeTimeout bounds the request/reply exchange when the caller set
// no deadline; the reply has to cross the tunnel.
const handshakeTimeout = 60 * time.Second

// tunnelExit opens a tunnel stream per connection and runs a short
// handshake on it naming the destination.
type tunnelExit struct {
	name      string
	below     transport.Tunneler
	handshake func(io.ReadWriter, transport.Address) error
	// packet is the handshake that turns a stream into a carrier of
	// datagrams, for exits that have one.
	packet func(io.ReadWriter, transport.Address) error
}

func newTunnelExit(name string, handshake, packet func(io.ReadWriter, transport.Address) error) transport.Factory {
	return func(_ context.Context, _ transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
		tunneler, ok := below.(transport.Tunneler)
		if !ok {
			return nil, fmt.Errorf("exit %s: stage below (%T) offers no tunnel", name, below)
		}
		var none struct{}
		if err := transport.DecodeOptions(raw, &none); err != nil {
			return nil, err
		}
		return &tunnelExit{name: name, below: tunneler, handshake: handshake, packet: packet}, nil
	}
}

func (e *tunnelExit) Name() string { return e.name }
func (e *tunnelExit) Close() error { return nil }

func (e *tunnelExit) Capabilities() transport.Capability {
	if e.packet != nil {
		return transport.CapStream | transport.CapDatagram
	}
	return transport.CapStream
}

// DialStream opens a tunnel stream and asks the far end to connect it to dst.
func (e *tunnelExit) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return e.open(ctx, dst, e.handshake)
}

// DialPacket opens a tunnel stream and asks the far end to exchange
// datagrams with dst over it. The returned socket is connected to dst: the
// address given to WriteTo is ignored.
func (e *tunnelExit) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	if e.packet == nil {
		return nil, fmt.Errorf("exit %s: carries no datagrams", e.name)
	}
	stream, err := e.open(ctx, dst, e.packet)
	if err != nil {
		return nil, err
	}
	return relay.NewPacketConn(stream), nil
}

// open opens a tunnel stream and runs handshake on it for dst.
func (e *tunnelExit) open(ctx context.Context, dst transport.Address, handshake func(io.ReadWriter, transport.Address) error) (net.Conn, error) {
	stream, err := e.below.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(handshakeTimeout)
	}
	stream.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { stream.SetDeadline(time.Now()) })
	err = handshake(stream, dst)
	stop()
	stream.SetDeadline(time.Time{})
	if err != nil {
		stream.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	return stream, nil
}
