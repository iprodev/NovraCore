// SPDX-License-Identifier: AGPL-3.0-or-later

package socks5

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

const (
	// maxFlows is how many destinations one association may exchange
	// datagrams with at a time; datagrams to further ones are dropped.
	maxFlows = 64
	// flowQueue is how many datagrams wait for a flow that is still
	// being opened or is slow; further ones are dropped.
	flowQueue = 32
	// flowIdleTimeout closes a flow nothing went through for this long.
	flowIdleTimeout = time.Minute
	// maxUDPPacket is the largest UDP datagram there is.
	maxUDPPacket = 65535
)

// association is one UDP ASSOCIATE: a UDP socket on which a client sends
// datagrams, each with a header naming its destination, and receives the
// answers with a header naming their source (RFC 1928 section 7). It lives
// as long as the TCP connection that asked for it.
//
// Each destination gets a flow of its own: a datagram socket from the
// packet dialer, connected to that destination. Answers therefore only come
// from where datagrams were sent.
type association struct {
	server *Server
	ctx    context.Context
	socket net.PacketConn
	// clientIP is the address the TCP connection came from; datagrams
	// from anywhere else are ignored.
	clientIP netip.Addr

	mu     sync.Mutex
	client net.Addr // where the client's datagrams come from
	flows  map[transport.Address]*flow
	wg     sync.WaitGroup
}

type flow struct {
	dst transport.Address
	out chan []byte
}

// associate serves a UDP ASSOCIATE request on conn until conn is closed.
func (s *Server) associate(ctx context.Context, conn net.Conn) {
	remote, ok := conn.RemoteAddr().(*net.TCPAddr)
	local, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if !ok || err != nil {
		writeReply(conn, transport.DialGeneralFailure)
		return
	}
	// The UDP socket is on the address the client reached the proxy at.
	socket, err := net.ListenPacket("udp", net.JoinHostPort(local, "0"))
	if err != nil {
		writeReply(conn, transport.DialGeneralFailure)
		return
	}
	defer socket.Close()
	bound := transport.AddressFromAddrPort(socket.LocalAddr().(*net.UDPAddr).AddrPort())
	if _, err := conn.Write(transport.AppendAddress([]byte{version5, byte(transport.DialOK), 0}, bound)); err != nil {
		return
	}
	conn.SetDeadline(time.Time{})

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		socket.Close()
		conn.Close()
	})
	defer stop()
	// Nothing more is expected on the TCP connection; its end is the end
	// of the association.
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		io.Copy(io.Discard, conn)
		cancel()
	}()

	a := &association{
		server: s, ctx: ctx, socket: socket,
		clientIP: remote.AddrPort().Addr().Unmap(),
		flows:    make(map[transport.Address]*flow),
	}
	a.receive()
	cancel()
	a.wg.Wait()
	<-watched
}

// receive hands the client's datagrams to their flows until the socket is
// closed.
func (a *association) receive() {
	buf := make([]byte, maxUDPPacket)
	for {
		n, from, err := a.socket.ReadFrom(buf)
		if err != nil {
			return
		}
		if udp, ok := from.(*net.UDPAddr); !ok || udp.AddrPort().Addr().Unmap() != a.clientIP {
			continue
		}
		dst, payload, err := parseDatagram(buf[:n])
		if err != nil {
			continue
		}
		a.send(from, dst, bytes.Clone(payload))
	}
}

// parseDatagram splits a client datagram into destination and payload:
// two reserved bytes, a fragment number, the address, the data. Fragments
// are not supported, as the RFC allows.
func parseDatagram(b []byte) (transport.Address, []byte, error) {
	if len(b) < 3 || b[2] != 0 {
		return transport.Address{}, nil, ErrProtocol
	}
	r := bytes.NewReader(b[3:])
	dst, err := transport.ReadAddress(r)
	if err != nil {
		return transport.Address{}, nil, err
	}
	return dst, b[len(b)-r.Len():], nil
}

// send queues payload on the flow to dst, starting the flow if need be.
func (a *association) send(from net.Addr, dst transport.Address, payload []byte) {
	a.mu.Lock()
	a.client = from
	f := a.flows[dst]
	if f == nil {
		if len(a.flows) >= maxFlows {
			a.mu.Unlock()
			return
		}
		f = &flow{dst: dst, out: make(chan []byte, flowQueue)}
		a.flows[dst] = f
		a.wg.Add(1)
		go a.run(f)
	}
	a.mu.Unlock()
	select {
	case f.out <- payload:
	default:
	}
}

// run carries one flow until it fails, goes idle, or the association ends.
func (a *association) run(f *flow) {
	defer a.wg.Done()
	defer func() {
		a.mu.Lock()
		delete(a.flows, f.dst)
		a.mu.Unlock()
	}()

	timeout := a.server.DialTimeout
	if timeout <= 0 {
		timeout = defaultDialTimeout
	}
	dctx, cancel := context.WithTimeout(a.ctx, timeout)
	conn, err := a.server.PacketDialer.DialPacket(dctx, f.dst)
	cancel()
	if err != nil {
		if !a.server.Unmet.Destination("udp "+f.dst.String(), strconv.Itoa(int(f.dst.Port()))+" over UDP") {
			a.server.Logger.Debug("socks5 datagram flow failed", "dst", f.dst, "err", err)
		}
		return
	}
	stop := context.AfterFunc(a.ctx, func() { conn.Close() })
	defer stop()

	// Answers go back to the client under a header naming the source.
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		header := transport.AppendAddress([]byte{0, 0, 0}, f.dst)
		buf := make([]byte, maxUDPPacket)
		copy(buf, header)
		for {
			n, _, err := conn.ReadFrom(buf[len(header):])
			if err != nil {
				return
			}
			conn.SetReadDeadline(time.Now().Add(flowIdleTimeout))
			a.mu.Lock()
			client := a.client
			a.mu.Unlock()
			a.socket.WriteTo(buf[:len(header)+n], client)
		}
	}()

	conn.SetReadDeadline(time.Now().Add(flowIdleTimeout))
	for running := true; running; {
		select {
		case p := <-f.out:
			conn.SetReadDeadline(time.Now().Add(flowIdleTimeout))
			if _, err := conn.WriteTo(p, nil); err != nil {
				running = false
			}
		case <-answered: // idle for too long, or the far end is gone
			running = false
		}
	}
	conn.Close()
	<-answered
}
