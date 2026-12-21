// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/deadline"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// defaultResponseDelay is how long a query may wait for downstream
	// data before it is answered empty. It stays under the ~2 s query
	// timeout of common public resolvers.
	defaultResponseDelay = time.Second
	// defaultIdleTimeout drops the queues of clients that stopped querying.
	defaultIdleTimeout = 2 * time.Minute
	// incomingQueueSize bounds upstream packets waiting for the session
	// layer, across all clients.
	incomingQueueSize = 1024
	// pendingQueueSize bounds queries waiting for an answer.
	pendingQueueSize = 256

	// maxStreams is the most TCP connections served at once; further ones
	// are closed as they arrive.
	maxStreams = 256
	// streamIdleTimeout closes a TCP connection that sent no query for
	// this long (RFC 7766 section 6.2.3).
	streamIdleTimeout = 30 * time.Second
	// streamWriteTimeout bounds writing one response to a TCP connection.
	streamWriteTimeout = 10 * time.Second
	// streamQueueSize bounds responses waiting to be written to one TCP
	// connection; beyond it they are dropped.
	streamQueueSize = 64
	// acceptBackoff is the pause after a failed accept.
	acceptBackoff = 50 * time.Millisecond
)

// ServerConfig configures a Server.
type ServerConfig struct {
	Zone    Zone
	Profile Profile
	// ResponseDelay bounds how long a query waits for data. Zero means
	// one second.
	ResponseDelay time.Duration
	// IdleTimeout forgets clients that sent nothing for this long. Zero
	// means two minutes.
	IdleTimeout time.Duration
	// Listener, if set, also takes queries over TCP (RFC 7766). The
	// server owns it from the moment Serve is called.
	Listener net.Listener
	// TwinKeep is how long an answer is kept for the twin of its query
	// (twins.go); zero means 15 s. TwinMemory caps what kept answers take
	// in all, TwinMemoryPerClient for one client; zero means 64 MB and
	// 4 MB.
	TwinKeep                        time.Duration
	TwinMemory, TwinMemoryPerClient int64
	Logger                          *slog.Logger
}

// ClientAddr is the net.Addr of one tunnel client on the server side.
type ClientAddr ClientID

func (a ClientAddr) Network() string { return "dnswire" }
func (a ClientAddr) String() string  { return ClientID(a).String() }

// Server answers DNS queries for one zone and carries tunnel data in them.
// Sessions exposes the tunnelled datagrams of every client.
type Server struct {
	cfg ServerConfig
	dns net.PacketConn
	// mtu is the largest downstream packet for each record type.
	mtu      map[Record]int
	sessions *sessionConn
	pending  chan pendingResponse
	twins    *twins
}

// pendingResponse is a tunnel query waiting for its answer. reply sends the
// answer back the way the query came and never blocks. key is what it is
// known by among its twins (twins.go).
type pendingResponse struct {
	q     query
	reply func([]byte)
	id    ClientID
	// key is what the query and its copies are known by; twin, whether
	// its client marked it as one that may have a twin (twins.go).
	key  uint64
	twin bool
}

// NewServer prepares a server that will answer queries arriving on dns.
// The server owns dns from the moment Serve is called.
func NewServer(dns net.PacketConn, cfg ServerConfig) (*Server, error) {
	if cfg.Profile == nil || cfg.Zone.name == "" {
		return nil, errors.New("dnswire: server needs a zone and a profile")
	}
	if cfg.ResponseDelay <= 0 {
		cfg.ResponseDelay = defaultResponseDelay
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	mtu := make(map[Record]int)
	for _, rec := range Records {
		n, err := downstreamMTU(cfg.Profile, rec)
		if err != nil {
			return nil, err
		}
		mtu[rec] = n
	}
	return &Server{
		cfg:      cfg,
		dns:      dns,
		mtu:      mtu,
		sessions: newSessionConn(),
		pending:  make(chan pendingResponse, pendingQueueSize),
		twins:    newTwins(cfg.TwinKeep, cfg.TwinMemory, cfg.TwinMemoryPerClient),
	}, nil
}

// Sessions is a net.PacketConn carrying the tunnelled datagrams of all
// clients. ReadFrom returns a ClientAddr; WriteTo takes one.
func (s *Server) Sessions() net.PacketConn { return s.sessions }

// MaxPacketSize is the largest downstream packet that fits in a response
// of the roomiest record type.
func (s *Server) MaxPacketSize() int { return s.mtu[RecordTXT] }

// MaxPacketSizeFor is the largest downstream packet that fits in a response
// to the client at addr, given the record type it last asked for.
func (s *Server) MaxPacketSizeFor(addr net.Addr) int {
	if id, ok := addr.(ClientAddr); ok {
		return s.mtu[s.sessions.record(ClientID(id))]
	}
	return s.mtu[RecordTXT]
}

// Serve answers queries until ctx is cancelled or the DNS connection fails.
// It closes the DNS connection, the listener and Sessions before returning.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	closeAll := func() {
		s.dns.Close()
		if s.cfg.Listener != nil {
			s.cfg.Listener.Close()
		}
	}
	stop := context.AfterFunc(ctx, closeAll)
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); s.respondLoop(ctx) }()
	go func() { defer wg.Done(); s.expireLoop(ctx) }()
	if s.cfg.Listener != nil {
		wg.Add(1)
		go func() { defer wg.Done(); s.acceptLoop(ctx, &wg) }()
	}

	err := s.receiveLoop(ctx)
	cancel()
	closeAll()
	s.sessions.Close()
	wg.Wait()
	if ctx.Err() != nil && errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

func (s *Server) receiveLoop(ctx context.Context) error {
	buf := make([]byte, maxMessageSize)
	for {
		n, from, err := s.dns.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return err
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.handleQuery(buf[:n], func(resp []byte) { s.dns.WriteTo(resp, from) }, false)
	}
}

// acceptLoop serves TCP connections until the listener is closed. Each
// connection is registered in wg.
func (s *Server) acceptLoop(ctx context.Context, wg *sync.WaitGroup) {
	slots := make(chan struct{}, maxStreams)
	for {
		conn, err := s.cfg.Listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return
			}
			s.cfg.Logger.Debug("accepting a connection failed", "err", err)
			select {
			case <-time.After(acceptBackoff):
				continue
			case <-ctx.Done():
				return
			}
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			s.serveStream(ctx, conn)
		}()
	}
}

// serveStream answers the queries of one TCP connection: each message has
// a two-byte length in front, and answers go back as they become ready, in
// any order (RFC 7766 section 6.2.1.1). A separate writer keeps a requester
// that does not read its answers from holding up anyone else.
func (s *Server) serveStream(ctx context.Context, conn net.Conn) {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	out := make(chan []byte, streamQueueSize)
	done := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for {
			select {
			case frame := <-out:
				conn.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
				if _, err := conn.Write(frame); err != nil {
					conn.Close() // stops the reader too
					return
				}
			case <-done:
				return
			}
		}
	}()
	reply := func(resp []byte) {
		frame := make([]byte, 2, 2+len(resp))
		binary.BigEndian.PutUint16(frame, uint16(len(resp)))
		select {
		case out <- append(frame, resp...):
		default:
		}
	}

	r := bufio.NewReader(conn)
	buf := make([]byte, maxMessageSize)
	var size [2]byte
	for {
		conn.SetReadDeadline(time.Now().Add(streamIdleTimeout))
		if _, err := io.ReadFull(r, size[:]); err != nil {
			break
		}
		n := int(binary.BigEndian.Uint16(size[:]))
		if n > len(buf) {
			break // no query is that long
		}
		if _, err := io.ReadFull(r, buf[:n]); err != nil {
			break
		}
		s.handleQuery(buf[:n], reply, true)
	}
	close(done)
	conn.Close()
	writer.Wait()
}

// handleQuery answers anything that is not tunnel data at once, like an
// ordinary authoritative server would, and hands tunnel queries to the
// responder. stream tells that the query came over TCP, where the size of
// the answer is not limited by what the requester advertises.
func (s *Server) handleQuery(msg []byte, reply func([]byte), stream bool) {
	q, err := parseQuery(msg)
	if err != nil {
		return // not worth answering
	}
	answer := func(rcode dnsmessage.RCode, aa bool) {
		if resp, err := buildResponse(q, rcode, aa, nil); err == nil {
			reply(resp)
		}
	}

	if q.header.OpCode != 0 {
		answer(dnsmessage.RCodeNotImplemented, false)
		return
	}
	if q.question.Name.Length == 0 || q.optCount > 1 {
		answer(dnsmessage.RCodeFormatError, false)
		return
	}
	prefix, inZone := splitName(q.question.Name.String(), s.cfg.Zone)
	if !inZone {
		answer(dnsmessage.RCodeRefused, false)
		return
	}
	if q.optCount == 1 && q.ednsVersion != 0 {
		answer(rcodeBadVers, true)
		return
	}
	// Names inside the zone exist; types that carry no tunnel simply
	// have no data. Answering NODATA rather than NXDOMAIN keeps resolvers
	// that minimise query names (RFC 9156) walking down to the full name.
	rec, tunnel := recordOf(q.question.Type)
	if !tunnel || prefix == "" {
		answer(dnsmessage.RCodeSuccess, true)
		return
	}
	// A name that does not decode does not exist for TXT. For address
	// types it has no data instead: those are the types resolvers use
	// when they minimise, and what they then ask for is only the end of
	// a name.
	undecodable := func() {
		if rec == RecordTXT {
			answer(dnsmessage.RCodeNameError, true)
		} else {
			answer(dnsmessage.RCodeSuccess, true)
		}
	}
	payload, err := decodePrefix(prefix)
	if err != nil {
		undecodable()
		return
	}
	id, twin, packets, err := s.cfg.Profile.ParseUpstream(payload)
	if err != nil {
		undecodable()
		return
	}
	if !stream && q.ednsSize < ednsPayloadSize {
		// The answer may be larger than the requester takes over UDP.
		// Where TCP is served, a truncated answer makes it ask again
		// there (RFC 7766 section 5); the query is not used until then.
		// Otherwise the requester must use EDNS(0).
		if s.cfg.Listener == nil {
			answer(dnsmessage.RCodeFormatError, true)
		} else if resp, err := buildTruncated(q); err == nil {
			reply(resp)
		}
		return
	}

	s.sessions.touch(id, rec)
	pr := pendingResponse{q: q, reply: reply, id: id, twin: twin, key: s.twins.key(q.question.Name.String())}
	switch verdict, kept := s.twins.arrive(pr, time.Now()); verdict {
	case twinJoined:
		return // answered with its pair, which waits
	case twinKept:
		s.answerTwin(pr, kept)
		return
	}
	for _, p := range packets {
		s.sessions.deliver(p, ClientAddr(id))
	}

	select {
	case s.pending <- pr:
	default:
		// Too many queries waiting: answer this one empty right away.
		s.answer(pr, []byte{})
	}
}

// answer answers p with payload, and the copies of it that waited for it.
func (s *Server) answer(p pendingResponse, payload []byte) {
	s.answerWith(p, payload)
	for _, w := range s.twins.answered(p, payload, time.Now()) {
		s.answerTwin(w, payload)
	}
}

// answerTwin answers p, a twin, with its pair's answer: what of it fits
// p's record type. If its pair's answer had packets and none fits, p goes
// on as a query of its own, waiting for data that fits it.
func (s *Server) answerTwin(p pendingResponse, payload []byte) {
	fitting, whole := s.fitting(p.q, payload)
	if whole || len(fitting) > 0 {
		s.answerWith(p, fitting)
		return
	}
	select {
	case s.pending <- p:
	default:
		s.answerWith(p, []byte{})
	}
}

// fitting is what of payload, packets in frames, fits an answer to q: all
// of it (whole), or the packets that fit, in order.
func (s *Server) fitting(q query, payload []byte) (fit []byte, whole bool) {
	room, _, err := responseRoom(q)
	if err != nil {
		return []byte{}, false
	}
	if len(payload) <= room {
		return payload, true
	}
	packets, err := s.cfg.Profile.ParseDownstream(payload)
	if err != nil {
		return []byte{}, false
	}
	fit = []byte{}
	for _, p := range packets {
		if len(fit)+s.cfg.Profile.FrameSize(len(p)) <= room {
			fit = s.cfg.Profile.AppendFrame(fit, p)
		}
	}
	return fit, false
}

// answerWith answers p with payload, which fits it.
func (s *Server) answerWith(p pendingResponse, payload []byte) {
	resp, err := buildResponse(p.q, dnsmessage.RCodeSuccess, true, payload)
	if err != nil {
		s.cfg.Logger.Debug("building response failed", "err", err)
		return
	}
	p.reply(resp)
}

// respondLoop answers tunnel queries, one at a time, filling each answer
// with as many downstream packets for that client as fit. A query waits up
// to ResponseDelay for its first packet, but a newer query cuts the wait
// short, so the server always keeps answering.
func (s *Server) respondLoop(ctx context.Context) {
	var next *pendingResponse
	for {
		rec := next
		next = nil
		if rec == nil {
			select {
			case r := <-s.pending:
				rec = &r
			case <-ctx.Done():
				return
			}
		}

		payload, newer := s.collect(ctx, *rec)
		next = newer
		s.answer(*rec, payload)
	}
}

// collect gathers downstream data for rec. It returns the payload and,
// if one arrived while waiting, the next query to answer.
//
// A client may ask in records of several types (each resolver in the type
// it lets through), so a packet that does not fit this answer is kept for
// a roomier one, and smaller packets go first; only one that would not fit
// even in TXT is dropped.
func (s *Server) collect(ctx context.Context, rec pendingResponse) ([]byte, *pendingResponse) {
	room, roomiest, err := responseRoom(rec.q)
	if err != nil {
		return []byte{}, nil
	}
	cq := s.sessions.queue(rec.id)
	payload := []byte{}
	fits := func(p []byte) bool { return len(payload)+s.cfg.Profile.FrameSize(len(p)) <= room }
	timer := time.NewTimer(s.cfg.ResponseDelay)
	defer timer.Stop()

	for {
		if it, ok := cq.takeKept(fits); ok {
			payload = s.cfg.Profile.AppendFrame(payload, cq.out.went(it))
			continue
		}
		if len(cq.kept) >= maxKept {
			return payload, nil // what waits does not fit this answer
		}
		it, ok := cq.out.take()
		for !ok {
			if len(payload) > 0 {
				return payload, nil // only the first packet is waited for
			}
			select {
			case <-cq.out.ready:
				it, ok = cq.out.take()
			case <-timer.C:
				return payload, nil
			case r := <-s.pending:
				return payload, &r
			case <-ctx.Done():
				return payload, nil
			}
		}
		switch {
		case fits(it.p):
			payload = s.cfg.Profile.AppendFrame(payload, cq.out.went(it))
		case s.cfg.Profile.FrameSize(len(it.p)) > roomiest:
			cq.out.drop(it) // it can never fit
		default:
			cq.kept = append(cq.kept, it)
		}
	}
}

// maxKept is how many packets of a client are kept for a roomier answer.
const maxKept = 64

func (s *Server) expireLoop(ctx context.Context) {
	t := time.NewTicker(s.cfg.IdleTimeout / 4)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.sessions.expire(time.Now().Add(-s.cfg.IdleTimeout))
			s.twins.expire(time.Now())
		case <-ctx.Done():
			return
		}
	}
}

// responseRoom is the payload capacity of a response to q, in records of
// the type q asks for, and in TXT, the roomiest.
func responseRoom(q query) (room, roomiest int, err error) {
	empty, err := buildResponse(q, dnsmessage.RCodeSuccess, true, nil)
	if err != nil {
		return 0, 0, err
	}
	left := ednsPayloadSize - len(empty)
	return Record(q.question.Type).capacity(left), RecordTXT.capacity(left), nil
}

// downstreamMTU is the largest packet that fits in a response, in records
// of type rec, to a query with the longest possible name.
func downstreamMTU(p Profile, rec Record) (int, error) {
	long := strings.Repeat("a", maxLabelLen)
	name, err := dnsmessage.NewName(long + "." + long + "." + long + "." + long[:61] + ".")
	if err != nil {
		return 0, err
	}
	room, _, err := responseRoom(query{
		question: dnsmessage.Question{Name: name, Type: dnsmessage.Type(rec), Class: dnsmessage.ClassINET},
		optCount: 1,
		ednsSize: ednsPayloadSize,
	})
	if err != nil {
		return 0, err
	}
	return room - (p.FrameSize(room) - room), nil
}

// ---------------------------------------------------------------------------

// sessionConn is the server's net.PacketConn towards the session layer.
type sessionConn struct {
	in chan inbound

	mu      sync.Mutex
	clients map[ClientID]*clientQueue
	// classify is how the session over the link knows its packets, for
	// each client's queue (packetQueue).
	classify func([]byte) transport.PacketClass
	left     func(to net.Addr, p []byte, waited time.Duration)

	readDeadline *deadline.Deadline
	closed       chan struct{}
	closeOnce    sync.Once
}

type inbound struct {
	p    []byte
	from ClientAddr
}

// clientQueue holds downstream packets for one client. kept is only
// touched by the responder goroutine.
type clientQueue struct {
	out *packetQueue
	// kept are packets that did not fit the answer they were taken for,
	// oldest first.
	kept     []queued
	lastSeen time.Time
	// record is the type of the client's latest query.
	record Record
}

// takeKept takes the oldest kept packet that fits.
func (q *clientQueue) takeKept(fits func([]byte) bool) (queued, bool) {
	for i, it := range q.kept {
		if fits(it.p) {
			q.kept = append(q.kept[:i], q.kept[i+1:]...)
			return it, true
		}
	}
	return queued{}, false
}

func newSessionConn() *sessionConn {
	return &sessionConn{
		in:           make(chan inbound, incomingQueueSize),
		clients:      make(map[ClientID]*clientQueue),
		readDeadline: deadline.New(),
		closed:       make(chan struct{}),
	}
}

func (c *sessionConn) queue(id ClientID) *clientQueue {
	c.mu.Lock()
	defer c.mu.Unlock()
	q, ok := c.clients[id]
	if !ok {
		q = &clientQueue{out: newPacketQueue(queueSize, ClientAddr(id)), lastSeen: time.Now()}
		q.out.classifyWith(c.classify)
		q.out.onLeave(c.left)
		c.clients[id] = q
	}
	return q
}

// touch notes that the client just sent a query asking for rec records.
func (c *sessionConn) touch(id ClientID, rec Record) {
	q := c.queue(id)
	c.mu.Lock()
	q.lastSeen = time.Now()
	q.record = rec
	c.mu.Unlock()
}

// record is the record type the client last asked for; TXT if it is not
// known.
func (c *sessionConn) record(id ClientID) Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	if q, ok := c.clients[id]; ok && q.record != 0 {
		return q.record
	}
	return RecordTXT
}

func (c *sessionConn) expire(before time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, q := range c.clients {
		if q.lastSeen.Before(before) {
			delete(c.clients, id)
		}
	}
}

func (c *sessionConn) deliver(p []byte, from ClientAddr) {
	select {
	case c.in <- inbound{p: append([]byte(nil), p...), from: from}:
	default:
	}
}

func (c *sessionConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case m := <-c.in:
		return copy(p, m.p), m.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-c.readDeadline.Done():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *sessionConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	to, ok := addr.(ClientAddr)
	if !ok {
		return 0, errors.New("dnswire: address is not a ClientAddr")
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.queue(ClientID(to)).out.push(p)
	return len(p), nil
}

// OnLeave has left told of each packet as it leaves a client's queue for
// an answer, with how long it waited (transport.Departures).
func (c *sessionConn) OnLeave(left func(to net.Addr, p []byte, waited time.Duration)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.left = left
	for _, q := range c.clients {
		q.out.onLeave(left)
	}
}

// Holds reports whether a packet of key waits for an answer to the client
// at to (transport.Departures).
func (c *sessionConn) Holds(to net.Addr, key uint64) bool {
	a, ok := to.(ClientAddr)
	if !ok {
		return false
	}
	c.mu.Lock()
	q := c.clients[ClientID(a)]
	c.mu.Unlock()
	return q != nil && q.out.holds(key)
}

// ClassifyWith has each client's queue of packets waiting for an answer
// know them by classify (packetQueue), as the session over the link tells
// it.
func (c *sessionConn) ClassifyWith(classify func([]byte) transport.PacketClass) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.classify = classify
	for _, q := range c.clients {
		q.out.classifyWith(classify)
	}
}

func (c *sessionConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *sessionConn) LocalAddr() net.Addr { return ClientAddr{} }

func (c *sessionConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *sessionConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *sessionConn) SetWriteDeadline(time.Time) error { return nil }
