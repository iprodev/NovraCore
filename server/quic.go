// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/apernet/quic-go"

	"github.com/iprodev/novracore/internal/bbrtry"
	"github.com/iprodev/novracore/internal/noise"
	"github.com/iprodev/novracore/internal/session"
	"github.com/iprodev/novracore/internal/udpway"
)

// quicInbound serves sessions over QUIC, each in the first stream of a
// connection, on one UDP port or a range of them read as one.
type quicInbound struct {
	tls     *tls.Config
	obfs    string
	session session.ServerConfig
	handle  func(context.Context, net.Conn)
	log     *slog.Logger
}

// listenQUIC opens a QUIC inbound's sockets: its port, and the ports it
// hops over. keep is told of each (udpfrag.Sockets).
func listenQUIC(ctx context.Context, in Inbound, keep func(*net.UDPConn) error) (*udpway.Sockets, error) {
	host, portText, err := net.SplitHostPort(in.listen())
	if err != nil {
		return nil, err
	}
	base, _, err := parsePorts(portText)
	if err != nil {
		return nil, err
	}
	ports := []uint16{base}
	first, last, _ := parsePorts(in.Ports)
	for p := int(first); first != 0 && p <= int(last); p++ {
		if uint16(p) != base {
			ports = append(ports, uint16(p))
		}
	}
	conns, err := udpway.Listen(ctx, host, ports)
	if err != nil {
		return nil, err
	}
	for _, c := range conns {
		if err := keep(c); err != nil {
			for _, c := range conns {
				c.Close()
			}
			return nil, err
		}
	}
	return udpway.NewSockets(conns), nil
}

func (q *quicInbound) serve(ctx context.Context, socks *udpway.Sockets) error {
	var pc net.PacketConn = socks
	if q.obfs != "" {
		pc = udpway.Scramble(pc, q.obfs)
	}
	tr := &quic.Transport{Conn: pc}
	defer func() {
		// The sockets first: QUIC waits for its reader, which they free.
		socks.Close()
		tr.Close()
	}()
	ln, err := tr.Listen(q.tls, session.APConfig(q.obfs != ""))
	if err != nil {
		return err
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go q.conn(ctx, conn)
	}
}

func (q *quicInbound) conn(ctx context.Context, conn *quic.Conn) {
	defer conn.CloseWithError(0, "")
	bbrtry.Use(conn)
	actx, cancel := context.WithTimeout(ctx, tlsHandshakeTimeout)
	stream, err := conn.AcceptStream(actx)
	cancel()
	if err != nil {
		return
	}
	sc := session.APStream(conn, stream)
	defer sc.Close()
	sc.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	secured, err := session.Handshake(sc, q.session)
	if err != nil {
		var refused *noise.RefusedError
		if errors.As(err, &refused) {
			q.log.Debug("refused", "reason", refused.Reason)
		}
		return
	}
	sc.SetDeadline(time.Time{})
	session.Run(ctx, secured, q.session, q.handle)
}
