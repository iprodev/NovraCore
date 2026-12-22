// SPDX-License-Identifier: AGPL-3.0-or-later

// Package exit holds the top stages of a chain: the ones that decide who
// finally talks to the internet.
package exit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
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
// exchanges datagrams, on the client's behalf. Its connections can be half
// closed, as TCP's can, where the server is new enough (relay.CmdFramed).
var RelaySpec = transport.Spec{
	Kind:     transport.KindExit,
	Name:     RelayName,
	Requires: transport.CapTunnel,
	Provides: transport.CapStream | transport.CapDatagram,
	New: func(ctx context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
		st, err := newTunnelExit(RelayName, relay.Connect, relay.Packet)(ctx, env, below, raw)
		if err != nil {
			return nil, err
		}
		e := st.(*tunnelExit)
		e.framed = relay.ConnectFramed
		return e, nil
	},
}

// SOCKS5Spec registers the SOCKS5 exit: the far end of the tunnel is a
// SOCKS5 proxy, as with a server that pipes its streams to one.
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
	// framed, for exits that have one, is the handshake for a connection
	// carried in frames, which can be half closed; plain says that the
	// far end does not know it, and handshake is used instead.
	framed func(io.ReadWriter, transport.Address) error
	plain  atomic.Bool
	log    *slog.Logger
}

func newTunnelExit(name string, handshake, packet func(io.ReadWriter, transport.Address) error) transport.Factory {
	return func(_ context.Context, env transport.Env, below transport.Stage, raw json.RawMessage) (transport.Stage, error) {
		tunneler, ok := below.(transport.Tunneler)
		if !ok {
			return nil, fmt.Errorf("exit %s: stage below (%T) offers no tunnel", name, below)
		}
		var none struct{}
		if err := transport.DecodeOptions(raw, &none); err != nil {
			return nil, err
		}
		log := env.Logger
		if log == nil {
			log = slog.New(slog.DiscardHandler)
		}
		return &tunnelExit{name: name, below: tunneler, handshake: handshake, packet: packet, log: log.With("component", name)}, nil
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

// DialStream opens a tunnel stream and asks the far end to connect it to
// dst: in frames, where the exit has them and the far end knows them, so
// that the connection can be half closed. A far end that does not know
// them says so once, and is asked the old way from then on.
func (e *tunnelExit) DialStream(ctx context.Context, dst transport.Address) (net.Conn, error) {
	if e.framed != nil && !e.plain.Load() {
		stream, err := e.open(ctx, dst, e.framed)
		if err == nil {
			return relay.NewFramedConn(stream), nil
		}
		if transport.CodeOf(err) != transport.DialCommandNotSupported {
			return nil, err
		}
		if !e.plain.Swap(true) {
			e.log.Info("the server is of an older version: it cannot be told when a connection has finished sending")
		}
	}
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

// Account asks the server for the user's own account: what they have used
// and what they were given. Only the relay exit can; a server that keeps no
// accounts answers "command not supported".
func (e *tunnelExit) Account(ctx context.Context) (relay.Account, error) {
	if e.name != RelayName {
		return relay.Account{}, errors.ErrUnsupported
	}
	var a relay.Account
	stream, err := e.open(ctx, transport.Address{}, func(rw io.ReadWriter, _ transport.Address) error {
		var err error
		a, err = relay.AskAccount(rw)
		return err
	})
	if err != nil {
		return relay.Account{}, err
	}
	stream.Close()
	return a, nil
}

// Fill asks the server for relay.FillSize bytes and returns how many came
// (relay.CmdFill): whether the way carries more than the first bytes of a
// connection. Only the relay exit can.
func (e *tunnelExit) Fill(ctx context.Context) (int64, error) {
	if e.name != RelayName {
		return 0, errors.ErrUnsupported
	}
	var got int64
	stream, err := e.open(ctx, transport.Address{}, func(rw io.ReadWriter, _ transport.Address) error {
		var err error
		got, err = relay.AskFill(rw)
		return err
	})
	if err != nil {
		return got, err
	}
	stream.Close()
	return got, nil
}

// Report tells the server how the client's ways did. Only the relay exit
// can; a server that does not keep reports answers "command not
// supported".
func (e *tunnelExit) Report(ctx context.Context, r relay.Report) error {
	if e.name != RelayName {
		return errors.ErrUnsupported
	}
	stream, err := e.open(ctx, transport.Address{}, func(rw io.ReadWriter, _ transport.Address) error {
		return relay.SendReport(rw, r)
	})
	if err != nil {
		return err
	}
	return stream.Close()
}

// Hints asks the server how its ways did by network. Only the relay exit
// can; a server older than hints answers "command not supported".
func (e *tunnelExit) Hints(ctx context.Context) (relay.Hints, error) {
	if e.name != RelayName {
		return relay.Hints{}, errors.ErrUnsupported
	}
	var h relay.Hints
	stream, err := e.open(ctx, transport.Address{}, func(rw io.ReadWriter, _ transport.Address) error {
		var err error
		h, err = relay.AskHints(rw)
		return err
	})
	if err != nil {
		return relay.Hints{}, err
	}
	stream.Close()
	return h, nil
}

// Ways asks the server for the user's link, as its ways are now: "" where
// they are those of tag. Only the relay exit can; a server older than this
// answers "command not supported".
func (e *tunnelExit) Ways(ctx context.Context, tag []byte) (string, error) {
	if e.name != RelayName {
		return "", errors.ErrUnsupported
	}
	var link string
	stream, err := e.open(ctx, transport.Address{}, func(rw io.ReadWriter, _ transport.Address) error {
		var err error
		link, err = relay.AskWays(rw, tag)
		return err
	})
	if err != nil {
		return "", err
	}
	stream.Close()
	return link, nil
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
