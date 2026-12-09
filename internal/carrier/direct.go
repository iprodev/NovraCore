// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"encoding/json"
	"net"

	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/transport"
)

// DirectName is the name of the direct carrier in profiles.
const DirectName = "direct"

// DirectSpec registers the direct carrier: plain TCP and UDP sockets, for
// networks where the stage above gets through on its own.
var DirectSpec = transport.Spec{
	Kind:     transport.KindCarrier,
	Name:     DirectName,
	Provides: transport.CapStream | transport.CapDatagram,
	New:      newDirect,
}

// Direct is the direct carrier stage.
type Direct struct{}

func newDirect(_ context.Context, _ transport.Env, _ transport.Stage, raw json.RawMessage) (transport.Stage, error) {
	var none struct{}
	if err := transport.DecodeOptions(raw, &none); err != nil {
		return nil, err
	}
	return Direct{}, nil
}

func (Direct) Name() string { return DirectName }
func (Direct) Close() error { return nil }

func (Direct) Capabilities() transport.Capability {
	return transport.CapStream | transport.CapDatagram
}

// DialStream connects to dst over TCP.
func (Direct) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	return sockmark.Dialer().DialContext(ctx, "tcp", dst.String())
}

// DialPacket opens a UDP socket connected to dst.
func (Direct) DialPacket(ctx context.Context, dst transport.Address) (net.PacketConn, error) {
	conn, err := sockmark.Dialer().DialContext(ctx, "udp", dst.String())
	if err != nil {
		return nil, err
	}
	return transport.ConnectedPacketConn(conn), nil
}
