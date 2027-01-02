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
	// WritePacket sends an IP packet to the application it is for. It
	// keeps nothing of p, and is called from several goroutines at once.
	WritePacket(p []byte) error
	// MTU returns the size of the largest packet the device carries. One
	// that takes larger packets of TCP from here says so by being a
	// netstack.LargeOutlet too.
	MTU() int
	// Close makes ReadPacket return.
	Close() error
}

// A BatchDevice is a Device that hands over all the packets that are waiting in
// it at once.
type BatchDevice interface {
	Device
	// ReadPackets waits for a packet and returns how many it put in bufs:
	// that one, and those that were waiting behind it. Each of bufs has
	// room for the MTU, and is cut to the size of its packet.
	ReadPackets(bufs [][]byte) (int, error)
}

// A Dialer reaches the destinations applications ask for.
type Dialer interface {
	// Sniffs reports whether what an application sends first could
	// change what happens to a connection that is known by its address:
	// by the name it wants, or by what it speaks. Where it could, that
	// is looked at before the destination is reached.
	Sniffs() bool
	// Names reports whether the name alone could, which a flow of datagrams
	// may take several to give.
	Names() bool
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
	// DialPacket opens a datagram socket towards dst. An error that is a
	// *Refused has the flow refused for a while, and the application told so.
	DialPacket(ctx context.Context, dst transport.Address, seen Seen) (net.PacketConn, error)
}

// Refused is the error of DialPacket for a flow that is to go nowhere, though its
// next datagram alone may not show why: QUIC's, which gives the name it wants in
// the first few and no more.
type Refused struct {
	Err error
	// Quiet has what the application sends thrown away, and nothing told to it:
	// so one that tries another port for a connection goes on with the one it had.
	Quiet bool
}

func (r *Refused) Error() string { return r.Err.Error() }
func (r *Refused) Unwrap() error { return r.Err }

// Seen is what was learned of a connection from what the application sent
// first.
type Seen struct {
	// Name is the name it wants, as its TLS ClientHello, over TCP or QUIC,
	// or its HTTP request gives it.
	Name string
	// Protocol is what it speaks: "tls", "http", "quic", "bittorrent",
	// or "" for none of these.
	Protocol string
	// GoesOn says that a flow of datagrams begins with one that can be of a
	// QUIC connection which began in another flow, and gives no name
	// (router.GoesOnWithQUIC).
	GoesOn bool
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
	// dnsIdle how long a DNS connection does.
	flowIdle = 2 * time.Minute
	dnsIdle  = 30 * time.Second
	// dnsOver is how long a flow of DNS datagrams lives once all it asked was
	// answered. Systems and browsers ask for nearly every name from a port of its
	// own, and a page may want dozens of them.
	dnsOver = time.Second
	// dnsTime is how long one query may take.
	dnsTime = 12 * time.Second
	// refusedFor is how long a flow of datagrams that was refused stays so
	// (Refused): as long as a browser may send its first ones again.
	refusedFor = 30 * time.Second
	// maxFlows is how many flows of datagrams there may be at once, those that ask
	// for names apart, of which there may be maxAsking: a new one beyond that takes
	// the place of the one that was quiet for longest. Each that goes through the
	// tunnel is one of the streams a server lets a session have
	// (session.DefaultMostStreams, 1024), as is each connection: a quarter of them
	// is left to those.
	maxFlows  = 768
	maxAsking = 1024
	// maxRefused is how many that are refused are remembered.
	maxRefused = 2048
	// maxDatagram is the largest datagram carried.
	maxDatagram = 65535
	// batch is how many packets are taken from a BatchDevice at once, if
	// as many are waiting: what an application sends goes into the device
	// some ten packets at a time, and more where it sends fast.
	batch = 32
)

// datagramBuffers hold one datagram each while it is carried. A flow that waits
// for one has none.
var datagramBuffers = sync.Pool{New: func() any {
	b := make([]byte, maxDatagram)
	return &b
}}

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
	// unreached folds "a destination was not reached" by destination; and unmet takes them
	// all together, while there is no connection.
	unreached *logsum.Folder
	unmet     *logsum.Unmet

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
	flows  flows         // of datagrams
	asking flows         // those that ask for names
	idle   time.Duration // flowIdle, but in tests

	// refusedUntil are the flows of datagrams that go nowhere for now, and until
	// when.
	refusedMu    sync.Mutex
	refusedUntil map[netstack.Flow]time.Time
	sweptAt      time.Time     // when those that are over were forgotten last
	refuseFor    time.Duration // refusedFor, but in tests
}

// Start begins carrying what arrives on dev. A nil resolver leaves DNS
// queries to go where they were sent, like other datagrams. The log says of each
// destination that was not reached, but for those that unmet takes.
func Start(dev Device, dial Dialer, resolver Resolver, log *slog.Logger, unmet *logsum.Unmet) (*Ingress, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	in := &Ingress{dev: dev, dial: dial, resolver: resolver, log: log, idle: flowIdle, refuseFor: refusedFor,
		flows: flows{most: maxFlows}, asking: flows{most: maxAsking},
		unreached: logsum.New(log, slog.LevelDebug, "a destination was not reached", logEvery), unmet: unmet}
	in.ctx, in.cancel = context.WithCancel(context.Background())
	gateway, err := netstack.NewGateway(dev.MTU(), dev, in, log)
	if err != nil {
		in.cancel()
		return nil, err
	}
	in.gateway = gateway
	go in.read()
	return in, nil
}

// read hands the gateway what applications send, until the device ends.
func (in *Ingress) read() {
	var err error
	if dev, ok := in.dev.(BatchDevice); ok {
		mtu := dev.MTU()
		all, bufs := make([]byte, batch*mtu), make([][]byte, batch)
		for i := range bufs {
			bufs[i] = all[i*mtu:][:mtu:mtu]
		}
		var n int
		for {
			if n, err = dev.ReadPackets(bufs); err != nil {
				break
			}
			in.gateway.WritePackets(bufs[:n])
		}
	} else {
		buf := make([]byte, in.dev.MTU())
		var n int
		for {
			if n, err = in.dev.ReadPacket(buf); err != nil {
				break
			}
			in.gateway.WritePacket(buf[:n])
		}
	}
	if in.ctx.Err() == nil {
		in.log.Warn("the tunnel device stopped", "err", err)
	}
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
			in.notReached(false, dst, "", err)
			refuse()
			return
		}
		conn, err := accept()
		if err != nil {
			upstream.Close()
			return
		}
		cancel()
		transport.JoinApp(in.ctx, conn, upstream, dst.Port())
		return
	}

	// The connection is taken, and what the application sends first is
	// read for the name it wants.
	conn, err := accept()
	if err != nil {
		return
	}
	first, name := router.ReadFirst(conn, sniffTime, false)
	seen := Seen{Name: name, Protocol: router.Protocol(first)}
	upstream, err := in.dial.DialStream(ctx, dst, seen)
	if err != nil {
		in.notReached(false, dst, name, err)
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
	transport.JoinApp(in.ctx, conn, upstream, dst.Port())
}

// notReached has the log say that dst was not reached, over UDP or TCP, by the name the
// application wants there, if it has one.
func (in *Ingress) notReached(udp bool, dst transport.Address, name string, err error) {
	key, port := dst.String(), strconv.Itoa(int(dst.Port()))
	if name != "" {
		key = net.JoinHostPort(name, port)
	}
	var attrs []any
	if udp {
		key, port, attrs = "udp "+key, port+" over UDP", []any{"network", "udp"}
	}
	if in.unmet.Destination(key, port) {
		return
	}
	if attrs = append(attrs, "dst", dst.String()); udp || name != "" {
		attrs = append(attrs, "name", name)
	}
	in.unreached.Add(key, append(attrs, "err", err)...)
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
// networks, those the dialer knows to go nowhere, and those of a flow that was
// refused a short while ago, but for the names asked of the resolver, wherever
// they were sent.
func (in *Ingress) Refuses(flow netstack.Flow) bool {
	if in.resolver != nil && flow.Dst.Port() == 53 {
		return false
	}
	return own(flow.Dst.Addr()) || in.dial.RefusesPacket(transport.AddressFromAddrPort(flow.Dst)) || in.isRefused(flow)
}

// refused keeps a flow from going anywhere for a while. Its application is told at
// once, first being what it sent first, and with whatever it sends then; or, where
// that is to be quiet, not at all.
func (in *Ingress) refused(flow netstack.Flow, conn *netstack.Datagrams, first []byte, quiet bool) {
	if !quiet {
		in.refuse(flow)
		conn.Close()
		in.gateway.Again(flow, first)
		return
	}
	stop := context.AfterFunc(in.ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadDeadline(time.Now().Add(in.refuseFor))
	var some [1]byte // the rest of a datagram is dropped
	for {
		if _, err := conn.Read(some[:]); err != nil {
			return
		}
	}
}

// refuse has a flow refused for a while (Refuses).
func (in *Ingress) refuse(flow netstack.Flow) {
	now := time.Now()
	in.refusedMu.Lock()
	defer in.refusedMu.Unlock()
	if now.Sub(in.sweptAt) > in.refuseFor {
		in.sweptAt = now
		for f, until := range in.refusedUntil {
			if !now.Before(until) {
				delete(in.refusedUntil, f)
			}
		}
	}
	if in.refusedUntil == nil {
		in.refusedUntil = map[netstack.Flow]time.Time{}
	}
	if _, there := in.refusedUntil[flow]; !there && len(in.refusedUntil) >= maxRefused {
		// The one that has been refused longest makes room.
		oldest := flow
		var until time.Time
		for f, u := range in.refusedUntil {
			if until.IsZero() || u.Before(until) {
				oldest, until = f, u
			}
		}
		delete(in.refusedUntil, oldest)
	}
	in.refusedUntil[flow] = now.Add(in.refuseFor)
}

func (in *Ingress) isRefused(flow netstack.Flow) bool {
	in.refusedMu.Lock()
	defer in.refusedMu.Unlock()
	until, ok := in.refusedUntil[flow]
	if ok && !time.Now().Before(until) {
		delete(in.refusedUntil, flow)
		ok = false
	}
	return ok
}

// Datagrams implements netstack.Handler: the first datagram of a flow.
func (in *Ingress) Datagrams(flow netstack.Flow, conn *netstack.Datagrams) {
	defer conn.Close()
	if in.resolver != nil && flow.Dst.Port() == 53 {
		in.dnsFlow(conn)
		return
	}
	used, over := in.flows.begin(func() { conn.Close() })
	defer over()
	dst := transport.AddressFromAddrPort(flow.Dst)
	var first [][]byte
	var seen Seen
	if in.dial.Sniffs() {
		// The flow began with a datagram, which is there to be read; the
		// name a QUIC client wants may take more.
		first, seen.Name, seen.Protocol, _ = router.ReadFirstDatagrams(in.dial.Names(), sniffTime, func(until time.Time) ([]byte, error) {
			if until.IsZero() {
				until = time.Now().Add(sniffTime)
			}
			conn.SetReadDeadline(until)
			buf := datagramBuffers.Get().(*[]byte)
			defer datagramBuffers.Put(buf)
			n, err := conn.Read(*buf)
			if err != nil {
				return nil, err
			}
			return append([]byte{}, (*buf)[:n]...), nil
		})
		if len(first) == 0 {
			return
		}
		seen.GoesOn = router.GoesOnWithQUIC(first[0])
	}
	ctx, cancel := context.WithTimeout(in.ctx, dialTime)
	upstream, err := in.dial.DialPacket(ctx, dst, seen)
	cancel()
	if err != nil {
		in.notReached(true, dst, seen.Name, err)
		if refused := new(Refused); errors.As(err, &refused) && len(first) > 0 {
			in.refused(flow, conn, first[0], refused.Quiet)
		}
		return
	}
	defer upstream.Close()
	for _, d := range first {
		if _, err := upstream.WriteTo(d, nil); err != nil {
			return
		}
	}
	stop := context.AfterFunc(in.ctx, func() {
		conn.Close()
		upstream.Close()
	})
	defer stop()

	// A flow lives while datagrams pass, either way. A direction in which
	// none has come for that long looks when the last passed in the other:
	// a datagram then costs no more than noting when it passed.
	used.Store(time.Now().UnixNano())
	last := func() time.Time { return time.Unix(0, used.Load()) }
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		upstream.SetReadDeadline(time.Now().Add(in.idle))
		for {
			err := answer(conn, upstream, used)
			if err == nil {
				continue
			}
			left := in.idle - time.Since(last())
			if !isTimeout(err) || left <= 0 {
				return
			}
			upstream.SetReadDeadline(time.Now().Add(left))
		}
	}()
	conn.ReadEach(in.idle, last, &datagramBuffers, func(p []byte) error {
		used.Store(time.Now().UnixNano())
		_, err := upstream.WriteTo(p, nil)
		return err
	})
	upstream.Close()
	<-done
}

// answer carries the next datagram from upstream to the application, and notes
// when it passed.
func answer(conn net.Conn, upstream net.PacketConn, used *atomic.Int64) error {
	if err := transport.WaitDatagram(upstream); err != nil {
		return err
	}
	buf := datagramBuffers.Get().(*[]byte)
	defer datagramBuffers.Put(buf)
	n, _, err := upstream.ReadFrom(*buf)
	if err != nil {
		return err
	}
	used.Store(time.Now().UnixNano())
	_, err = conn.Write((*buf)[:n])
	return err
}

// dnsFlow answers the queries of a flow of DNS datagrams, and ends it soon after the
// last of them (dnsOver).
func (in *Ingress) dnsFlow(conn *netstack.Datagrams) {
	used, over := in.asking.begin(func() { conn.Close() })
	defer over()
	var waiting atomic.Int32 // queries without an answer yet
	last := func() time.Time {
		if waiting.Load() > 0 {
			return time.Now()
		}
		return time.Unix(0, used.Load())
	}
	conn.ReadEach(dnsOver, last, &datagramBuffers, func(p []byte) error {
		waiting.Add(1)
		used.Store(time.Now().UnixNano())
		query := append([]byte(nil), p...)
		go func() {
			ctx, cancel := context.WithTimeout(in.ctx, dnsTime)
			defer cancel()
			if response := in.resolver.Exchange(ctx, query, true); response != nil {
				conn.Write(response)
			}
			used.Store(time.Now().UnixNano())
			waiting.Add(-1)
		}()
		return nil
	})
}

// flows are the flows of datagrams there are of one kind, most at the most.
type flows struct {
	most int
	mu   sync.Mutex
	all  map[*flow]struct{}
}

// flow is one of them: when it was last used, in nanoseconds since the epoch, and what
// ends it.
type flow struct {
	used atomic.Int64
	end  func()
}

// begin takes a flow in, used now, until over is called. Where there is no room for it
// the one that was quiet for longest is ended.
func (f *flows) begin(end func()) (used *atomic.Int64, over func()) {
	one := &flow{end: end}
	one.used.Store(time.Now().UnixNano())
	f.mu.Lock()
	var quietest *flow
	if len(f.all) >= f.most {
		for other := range f.all {
			if quietest == nil || other.used.Load() < quietest.used.Load() {
				quietest = other
			}
		}
		delete(f.all, quietest)
	}
	if f.all == nil {
		f.all = map[*flow]struct{}{}
	}
	f.all[one] = struct{}{}
	f.mu.Unlock()
	if quietest != nil {
		quietest.end()
	}
	return &one.used, func() {
		f.mu.Lock()
		delete(f.all, one)
		f.mu.Unlock()
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}
