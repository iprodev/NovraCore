// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ingress takes IP packets from a tunnel device and turns them
// into what the rest of the engine carries: streams and datagrams, each
// with the destination the application asked for.
//
// A user-space TCP/IP stack stands behind the device and answers for
// every destination. A connection an application opens is completed here
// and joined to a stream the engine dials; a flow of datagrams is joined
// to a socket the engine opens; and a DNS query, whomever it was sent to,
// is answered by the engine's resolver, so that no name is asked of the
// network the tunnel is there to keep them from.
package ingress

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/logsum"
	"github.com/iprodev/novracore/internal/netstack"
	"github.com/iprodev/novracore/internal/router"
	"github.com/iprodev/novracore/internal/transport"
)

// A Device is where the packets come from and go to: a TUN device of the
// system's, or whatever stands in for one.
type Device interface {
	// ReadPacket waits for the next IP packet an application sent and
	// copies it into p, which has room for the MTU.
	ReadPacket(p []byte) (int, error)
	// WritePacket sends an IP packet to the application it is for.
	WritePacket(p []byte) error
	// MTU returns the size of the largest packet the device carries.
	MTU() int
	// Close makes ReadPacket return.
	Close() error
}

// A Dialer reaches the destinations applications ask for.
type Dialer interface {
	// Sniffs reports whether what an application sends first could
	// change what happens to a connection that is known by its address:
	// by the name it wants, or by what it speaks. Where it could, that
	// is looked at before the destination is reached.
	Sniffs() bool
	// NameOnly reports whether dst is an address that is no one's, which an
	// application was given for a site: that can be reached by its name alone,
	// which is looked for whatever Sniffs says.
	NameOnly(dst transport.Address) bool
	// DialStream opens a stream to dst, of which seen says what was
	// learned; it is empty where nothing was looked at.
	DialStream(ctx context.Context, dst transport.Address, seen Seen) (net.Conn, error)
	// RefusesPacket says whether datagrams to dst go nowhere, as is known
	// without opening anything: the application is told so at once.
	RefusesPacket(dst transport.Address) bool
	// DialPacket opens a datagram socket towards dst.
	DialPacket(ctx context.Context, dst transport.Address, seen Seen) (net.PacketConn, error)
}

// Seen is what was learned of a connection from what the application sent
// first.
type Seen struct {
	// Name is the name it wants, as its TLS ClientHello or HTTP request
	// gives it; empty for a flow of datagrams.
	Name string
	// Protocol is what it speaks: "tls", "http", "quic", "bittorrent",
	// or "" for none of these.
	Protocol string
}

// A Resolver answers DNS queries. It returns nil for what gets no answer.
type Resolver interface {
	Exchange(ctx context.Context, query []byte, udp bool) []byte
}

const (
	// dialTime is how long reaching a destination may take.
	dialTime = 20 * time.Second
	// sniffTime is how long an application has to say whom it wants
	// before it is taken to be waiting for the other side to speak
	// first. A browser sends its first bytes with the connection made.
	sniffTime = 300 * time.Millisecond
	// flowIdle is how long a flow of datagrams lives without one, and
	// dnsIdle how long a DNS connection or flow does.
	flowIdle = 2 * time.Minute
	dnsIdle  = 30 * time.Second
	// dnsTime is how long one query may take.
	dnsTime = 12 * time.Second
	// maxFlows is how many flows of datagrams there may be at once.
	maxFlows = 2048
	// maxDatagram is the largest datagram carried.
	maxDatagram = 65535
)

// Own are the device's own networks, as the phone's VPN and the Linux
// device are given them (mobile, tundev): the device and its resolver.
// Nothing there is anywhere else, so what is sent there, but to the
// resolver's port 53, is refused at once and not carried through the
// tunnel to be tried far away: Android's private DNS asks the resolver
// over TLS on 853, and is to hear at once that it cannot.
var Own = []netip.Prefix{netip.MustParsePrefix("198.18.110.0/30"), netip.MustParsePrefix("fd6e:6f76:7261::/126")}

// own reports whether a is in the device's own networks.
func own(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range Own {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// serverFirst are the ports on which the side that was called speaks
// first: mail, file transfer and remote shells. An application there sends
// nothing to find a name in, and is not made to wait.
// logEvery is how often a destination not reached again and again is said
// so in the log: once at first, then once with how often since.
const logEvery = 10 * time.Second

var serverFirst = map[uint16]bool{21: true, 22: true, 25: true, 110: true, 143: true, 587: true}

// Ingress carries what applications send into a device.
type Ingress struct {
	dev      Device
	dial     Dialer
	resolver Resolver
	log      *slog.Logger
	gateway  *netstack.Gateway
	// unreached folds "a destination was not reached" by destination.
	unreached *logsum.Folder

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	flows  atomic.Int32
}

// Start begins carrying what arrives on dev. A nil resolver leaves DNS
// queries to go where they were sent, like other datagrams.
func Start(dev Device, dial Dialer, resolver Resolver, log *slog.Logger) (*Ingress, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	in := &Ingress{dev: dev, dial: dial, resolver: resolver, log: log,
		unreached: logsum.New(log, slog.LevelDebug, "a destination was not reached", logEvery)}
	in.ctx, in.cancel = context.WithCancel(context.Background())
	gateway, err := netstack.NewGateway(dev.MTU(), in)
	if err != nil {
		in.cancel()
		return nil, err
	}
	in.gateway = gateway
	go func() {
		buf := make([]byte, dev.MTU())
		for {
			n, err := dev.ReadPacket(buf)
			if err != nil {
				if in.ctx.Err() == nil {
					log.Warn("the tunnel device stopped", "err", err)
				}
				return
			}
			gateway.WritePacket(buf[:n])
		}
	}()
	go func() {
		buf := make([]byte, dev.MTU())
		for {
			n, err := gateway.ReadPacket(buf)
			if err != nil {
				return
			}
			if err := dev.WritePacket(buf[:n]); err != nil && in.ctx.Err() == nil && !errors.Is(err, os.ErrClosed) {
				log.Debug("a packet was not written to the tunnel device", "err", err)
			}
		}
	}()
	return in, nil
}

// Close stops the ingress and closes its device. Everything in flight
// ends.
func (in *Ingress) Close() error {
	var err error
	in.once.Do(func() {
		in.cancel()
		err = in.dev.Close()
		in.gateway.Close()
	})
	return err
}

// Stream implements netstack.Handler: a connection an application opened.
func (in *Ingress) Stream(flow netstack.Flow, accept func() (net.Conn, error), refuse func()) {
	if in.resolver != nil && flow.Dst.Port() == 53 {
		conn, err := accept()
		if err != nil {
			return
		}
		in.dnsStream(conn)
		return
	}
	if own(flow.Dst.Addr()) {
		in.log.Debug("refused: the device's own address", "dst", flow.Dst.String())
		refuse()
		return
	}
	dst := transport.AddressFromAddrPort(flow.Dst)
	ctx, cancel := context.WithTimeout(in.ctx, dialTime)
	// The time is for reaching the destination; what is carried after
	// takes as long as it takes.
	defer cancel()

	if !in.dial.Sniffs() && !in.dial.NameOnly(dst) || serverFirst[flow.Dst.Port()] {
		// Nothing to wait for: the destination is reached first, and
		// the application is told what came of it, as by the
		// destination itself.
		upstream, err := in.dial.DialStream(ctx, dst, Seen{})
		if err != nil {
			in.unreached.Add(dst.String(), "dst", dst.String(), "err", err)
			refuse()
			return
		}
		conn, err := accept()
		if err != nil {
			upstream.Close()
			return
		}
		cancel()
		transport.Join(in.ctx, conn, upstream)
		return
	}

	// The connection is taken, and what the application sends first is
	// read for the name it wants.
	conn, err := accept()
	if err != nil {
		return
	}
	first, name := router.ReadFirst(conn, sniffTime)
	seen := Seen{Name: name, Protocol: router.Protocol(first)}
	upstream, err := in.dial.DialStream(ctx, dst, seen)
	if err != nil {
		key := dst.String()
		if name != "" {
			key = net.JoinHostPort(name, strconv.Itoa(int(flow.Dst.Port())))
		}
		in.unreached.Add(key, "dst", dst.String(), "name", name, "err", err)
		conn.Close()
		return
	}
	if len(first) > 0 {
		if _, err := upstream.Write(first); err != nil {
			conn.Close()
			upstream.Close()
			return
		}
	}
	cancel()
	transport.Join(in.ctx, conn, upstream)
}

// dnsStream answers the queries of a DNS connection: each with two bytes
// of length before it, as are the answers.
func (in *Ingress) dnsStream(conn net.Conn) {
	defer conn.Close()
	var write sync.Mutex
	for {
		conn.SetReadDeadline(time.Now().Add(dnsIdle))
		var size [2]byte
		if _, err := io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(in.ctx, dnsTime)
			defer cancel()
			response := in.resolver.Exchange(ctx, query, false)
			if response == nil || len(response) > maxDatagram {
				return
			}
			framed := make([]byte, 2+len(response))
			binary.BigEndian.PutUint16(framed, uint16(len(response)))
			copy(framed[2:], response)
			write.Lock()
			defer write.Unlock()
			conn.SetWriteDeadline(time.Now().Add(dnsIdle))
			conn.Write(framed)
		}()
	}
}

// Refuses implements netstack.Handler: datagrams to the device's own
// networks, and those the dialer knows to go nowhere, but for the names
// asked of the resolver, wherever they were sent.
func (in *Ingress) Refuses(flow netstack.Flow) bool {
	if in.resolver != nil && flow.Dst.Port() == 53 {
		return false
	}
	return own(flow.Dst.Addr()) || in.dial.RefusesPacket(transport.AddressFromAddrPort(flow.Dst))
}

// Datagrams implements netstack.Handler: the first datagram of a flow.
func (in *Ingress) Datagrams(flow netstack.Flow, conn net.Conn) {
	defer conn.Close()
	if in.flows.Add(1) > maxFlows {
		in.flows.Add(-1)
		return
	}
	defer in.flows.Add(-1)

	if in.resolver != nil && flow.Dst.Port() == 53 {
		in.dnsFlow(conn)
		return
	}
	dst := transport.AddressFromAddrPort(flow.Dst)
	var first []byte
	var seen Seen
	if in.dial.Sniffs() {
		// The flow began with a datagram, which is there to be read.
		first = make([]byte, maxDatagram)
		conn.SetReadDeadline(time.Now().Add(sniffTime))
		n, err := conn.Read(first)
		if err != nil {
			return
		}
		first = first[:n]
		seen.Protocol = router.DatagramProtocol(first)
	}
	ctx, cancel := context.WithTimeout(in.ctx, dialTime)
	upstream, err := in.dial.DialPacket(ctx, dst, seen)
	cancel()
	if err != nil {
		in.unreached.Add("udp "+dst.String(), "network", "udp", "dst", dst.String(), "err", err)
		return
	}
	defer upstream.Close()
	if first != nil {
		if _, err := upstream.WriteTo(first, nil); err != nil {
			return
		}
	}
	stop := context.AfterFunc(in.ctx, func() {
		conn.Close()
		upstream.Close()
	})
	defer stop()

	// A flow lives while datagrams pass, either way. Each direction
	// pushes the other's deadline along with its own.
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	alive := func() bool { return time.Since(time.Unix(0, last.Load())) < flowIdle }
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, maxDatagram)
		for {
			upstream.SetReadDeadline(time.Now().Add(flowIdle))
			n, _, err := upstream.ReadFrom(buf)
			if err != nil {
				if isTimeout(err) && alive() {
					continue
				}
				conn.Close()
				return
			}
			last.Store(time.Now().UnixNano())
			if _, err := conn.Write(buf[:n]); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, maxDatagram)
	for {
		conn.SetReadDeadline(time.Now().Add(flowIdle))
		n, err := conn.Read(buf)
		if err != nil {
			if isTimeout(err) && alive() {
				continue
			}
			break
		}
		last.Store(time.Now().UnixNano())
		if _, err := upstream.WriteTo(buf[:n], nil); err != nil {
			break
		}
	}
	upstream.Close()
	<-done
}

// dnsFlow answers the queries of a flow of DNS datagrams.
func (in *Ingress) dnsFlow(conn net.Conn) {
	buf := make([]byte, maxDatagram)
	for {
		conn.SetReadDeadline(time.Now().Add(dnsIdle))
		n, err := conn.Read(buf)
		if err != nil {
			return
		}
		query := append([]byte(nil), buf[:n]...)
		go func() {
			ctx, cancel := context.WithTimeout(in.ctx, dnsTime)
			defer cancel()
			if response := in.resolver.Exchange(ctx, query, true); response != nil {
				conn.Write(response)
			}
		}()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}
