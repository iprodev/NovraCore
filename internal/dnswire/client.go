// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"errors"
	"fmt"
	"hash/maphash"
	"log/slog"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/deadline"
	"github.com/iprodev/novracore/internal/transport"
)

const (
	// queueSize bounds the packets waiting in each direction. Packets
	// beyond it are dropped, as a congested UDP socket would; the session
	// layer retransmits.
	queueSize = 256

	// Idle polling: after initPollDelay without sending, poll; double the
	// delay after each idle poll, up to maxPollDelay. Any real send resets
	// the delay. A poll at least every second: what the server holds comes
	// within one, and a line back from a silence is seen within one, for a
	// query a second when idle.
	initPollDelay = 500 * time.Millisecond
	maxPollDelay  = time.Second

	// pollBurst caps the immediate polls owed after receiving data.
	pollBurst = 64

	// maxMessageSize is the largest DNS message read from the link.
	maxMessageSize = 4096
)

// ClientConfig configures a ClientConn.
type ClientConfig struct {
	Zone    Zone
	Profile Profile
	// Stealth trades most of the upstream capacity for query names that
	// look less like a tunnel's: about half as long, in labels of no
	// fixed length. The server needs no setting for it.
	Stealth bool
	// Record is the type of record answers come in; zero means TXT.
	Record Record
	// Auto lets a link that can (transport.RecordChooser) ask each
	// resolver in the roomiest type it lets through; Record is then
	// where it starts.
	Auto   bool
	Logger *slog.Logger
}

// ClientConn is a net.PacketConn whose packets travel to the tunnel server
// inside DNS queries and responses sent over link. The address passed to
// WriteTo is ignored; ReadFrom reports transport.PeerAddr. A session over it is
// what the packets come from instead, as each query is made (transport.Drawer).
type ClientConn struct {
	cfg   ClientConfig
	link  net.PacketConn
	idMu  sync.Mutex // for id and first
	id    ClientID
	shape shape
	mtu   int
	// zones are the tunnel's, and then those of others' that the link asks the server
	// itself under (transport.Renamer): a query carries as much as fits under each.
	zones []Zone

	// src is where the packets come from, and come to: out, until a session has them come
	// from itself (DrawFrom). wants has a token while there may be one to go.
	srcMu sync.Mutex
	src   transport.Source
	out   *packetQueue
	in    chan []byte
	wants chan struct{}
	poll  chan struct{}

	// chooser is the link, where it chooses record types; heard is set
	// once the server has answered with data, so the session exists there
	// with the downstream packet size the first queries told it.
	chooser transport.RecordChooser
	heard   atomic.Bool
	// first is the type the queries before that went in: the one the
	// server sized its packets by.
	first Record
	// outgrown is closed once no resolver in use carries that type any
	// more (roomLoop).
	outgrown chan struct{}
	// twins tells, where the link may send a query twice, whether it does
	// now (transport.Twinner).
	twins func() bool

	readDeadline *deadline.Deadline
	closed       chan struct{}
	closeOnce    sync.Once
	linkOnce     sync.Once
	wg           sync.WaitGroup
}

// NewClientConn starts a tunnel client over link. The ClientConn owns link
// and closes it when closed.
func NewClientConn(link net.PacketConn, cfg ClientConfig) (*ClientConn, error) {
	if cfg.Profile == nil {
		return nil, errors.New("dnswire: no profile")
	}
	if cfg.Zone.name == "" {
		return nil, errors.New("dnswire: no zone")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Record == 0 {
		cfg.Record = RecordTXT
	}
	names := shapeFor(cfg.Stealth)
	zones := []Zone{cfg.Zone}
	if rn, ok := link.(transport.Renamer); ok {
		for _, o := range OtherZones(rn.OtherNames(), cfg.Zone) {
			// One so long that the tunnel's packets have no room under it is left.
			if upstreamMTU(cfg.Profile, names, append(zones[:len(zones):len(zones)], o)) >= minUpstreamPacket {
				zones = append(zones, o)
			}
		}
		rn.RenameWith(func(query []byte, name string) ([]byte, error) {
			for _, o := range zones[1:] {
				if o.name == name {
					return Rename(query, cfg.Zone, o)
				}
			}
			return nil, fmt.Errorf("dnswire: no query goes under %s", name)
		})
	}
	mtu := upstreamMTU(cfg.Profile, names, zones)
	if mtu < minUpstreamPacket {
		return nil, fmt.Errorf("dnswire: zone %s leaves room for packets of only %d bytes, less than the %d needed",
			cfg.Zone, mtu, minUpstreamPacket)
	}
	c := &ClientConn{
		cfg:          cfg,
		link:         link,
		id:           NewClientID(),
		shape:        names,
		mtu:          mtu,
		zones:        zones,
		in:           make(chan []byte, queueSize),
		wants:        make(chan struct{}, 1),
		poll:         make(chan struct{}, pollBurst),
		readDeadline: deadline.New(),
		closed:       make(chan struct{}),
		outgrown:     make(chan struct{}),
	}
	c.out = newPacketQueue(queueSize, func(p []byte) {
		select {
		case c.in <- append([]byte(nil), p...):
		default:
		}
	})
	c.DrawFrom(c.out)
	if rc, ok := link.(transport.RecordChooser); ok {
		valid := func(resp []byte) bool {
			_, _, _, _, err := c.parse(resp)
			return err == nil
		}
		if cfg.Auto {
			var types []uint16
			for _, r := range Records {
				types = append(types, uint16(r))
			}
			rc.ChooseRecords(types, valid)
			c.chooser = rc
		} else {
			rc.ChooseRecords([]uint16{uint16(cfg.Record)}, valid)
		}
	}
	if pr, ok := link.(transport.Prober); ok {
		pr.SetProber(c.strayPoll)
	}
	if tw, ok := link.(transport.Twinner); ok {
		c.twins = tw.Twins
	}
	if ct, ok := link.(transport.CarryTeller); ok {
		ct.TellCarried(func(resp []byte) bool {
			payload, _, _, _, err := c.parse(resp)
			if err != nil {
				return false
			}
			packets, err := cfg.Profile.ParseDownstream(payload)
			return err == nil && len(packets) > 0
		})
	}
	c.wg.Add(2)
	go c.sendLoop()
	go c.recvLoop()
	if c.chooser != nil {
		c.wg.Add(1)
		go c.roomLoop()
	}
	return c, nil
}

// MaxPacketSize implements transport.PacketSizer: the largest packet that
// fits in one query under the zone.
func (c *ClientConn) MaxPacketSize() int { return c.mtu }

// ClientID returns the random ID routing this connection on the server.
func (c *ClientConn) ClientID() ClientID {
	c.idMu.Lock()
	defer c.idMu.Unlock()
	return c.id
}

func (c *ClientConn) setID(id ClientID) {
	c.idMu.Lock()
	c.id = id
	c.idMu.Unlock()
}

// roomier reports whether answers in a carry more than in b.
func roomier(a, b Record) bool {
	return slices.Index(Records, a) < slices.Index(Records, b)
}

// WriteTo queues p for sending. It never blocks: when the queue is full the
// packet is dropped, like an overloaded UDP socket would.
func (c *ClientConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if len(p) > c.mtu {
		return 0, errors.New("dnswire: packet larger than MaxPacketSize")
	}
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.out.push(p)
	return len(p), nil
}

// DrawFrom implements transport.Drawer.
func (c *ClientConn) DrawFrom(src transport.Source) {
	c.srcMu.Lock()
	c.src = src
	c.srcMu.Unlock()
	src.WakeWith(func() { poke(c.wants) })
	poke(c.wants)
}

func (c *ClientConn) source() transport.Source {
	c.srcMu.Lock()
	defer c.srcMu.Unlock()
	return c.src
}

// ReadFrom returns the next packet from the server.
func (c *ClientConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-c.in:
		return copy(p, pkt), transport.PeerAddr{}, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case <-c.readDeadline.Done():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

// Close stops the connection and closes its link.
func (c *ClientConn) Close() error {
	c.shutdown()
	var err error
	c.linkOnce.Do(func() { err = c.link.Close() })
	c.wg.Wait()
	return err
}

// shutdown marks the connection closed; it is safe to call more than once.
func (c *ClientConn) shutdown() {
	c.closeOnce.Do(func() { close(c.closed) })
}

func (c *ClientConn) LocalAddr() net.Addr { return transport.PeerAddr{} }

func (c *ClientConn) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

func (c *ClientConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return nil
}

// SetWriteDeadline is a no-op: writes never block.
func (c *ClientConn) SetWriteDeadline(time.Time) error { return nil }

// sendLoop makes queries: one after another while there are packets to go, and polls, which
// are owed for the answers that brought something, or due when nothing went for a while.
func (c *ClientConn) sendLoop() {
	defer c.wg.Done()

	pollDelay := initPollDelay
	timer := time.NewTimer(pollDelay)
	defer timer.Stop()

	for {
		polls, idle := false, false
		select {
		case <-c.wants:
		case <-c.poll:
			polls = true
		case <-timer.C:
			polls, idle = true, true
		case <-c.closed:
			return
		}
		went := 0
		for polls || c.source().Waits() {
			ok, err := c.ask(polls)
			if err != nil {
				select {
				case <-c.closed:
					return
				default:
				}
				c.cfg.Logger.Debug("dns query send failed", "err", err)
			}
			if !ok || err != nil {
				break
			}
			went++
			polls = false // from now on only as long as there is something to go
		}
		switch {
		case idle && went < 2:
			pollDelay = min(pollDelay*2, maxPollDelay)
		case went > 0:
			pollDelay = initPollDelay
		default:
			continue
		}
		timer.Reset(pollDelay)
	}
}

// ask sends a query with the packets that are to go now, and reports whether it did: not with
// none, unless it is a poll; nor where the link has no room for one. It is made once there is
// room, which may be a while after: what goes in it is what is wanted most by then.
func (c *ClientConn) ask(poll bool) (went bool, err error) {
	query := func() ([]byte, error) {
		packets := c.fill(poll)
		switch {
		case len(packets) > 0 && !poll:
			// A query with data also serves as one owed poll.
			select {
			case <-c.poll:
			default:
			}
		case len(packets) == 0 && !poll:
			return nil, nil
		}
		return c.query(packets)
	}
	if late, ok := c.link.(transport.LateWriter); ok {
		return late.WriteLate(query)
	}
	msg, err := query()
	if msg == nil || err != nil {
		return false, err
	}
	_, err = c.link.WriteTo(msg, transport.PeerAddr{})
	return err == nil, err
}

// fill is the packets to go in one query; anyway is that it goes with none, too.
func (c *ClientConn) fill(anyway bool) (packets [][]byte) {
	src, capacity := c.source(), c.shape.capacityIn(c.zones)
	for {
		room := capacity - c.cfg.Profile.UpstreamSize(packets)
		if room -= uvarintLen(room); room <= 0 {
			return packets
		}
		p := src.Next(min(room, c.mtu), anyway || len(packets) > 0)
		if p == nil {
			return packets
		}
		packets = append(packets, p)
	}
}

// query is the message of a query that carries packets.
func (c *ClientConn) query(packets [][]byte) ([]byte, error) {
	twin := c.twins != nil && c.twins()
	named := func() (dnsmessage.Name, error) {
		return c.shape.encode(c.cfg.Profile.AppendUpstream(nil, c.ClientID(), twin, packets), c.cfg.Zone)
	}
	name, err := named()
	if err != nil {
		return nil, err
	}
	rec := c.cfg.Record
	if c.chooser != nil {
		// Until the server has the session, its first queries are in
		// the least roomy type in use: the server sizes the packets it
		// sends by them, and those then fit every answer. After that,
		// TXT, which the link puts in each resolver's own type.
		rec = RecordTXT
		if !c.heard.Load() {
			if t := Record(c.chooser.SmallestRecord()); t != 0 {
				rec = t
			}
			// Never roomier again than the queries before.
			if c.first != 0 && roomier(rec, c.first) {
				rec = c.first
			}
			if c.first != 0 && roomier(c.first, rec) {
				// Resolvers turned out not to carry the type the first
				// queries were in. Where those reached the server, it
				// sized the packets it sends by them: begin afresh, as
				// another client, before anything was heard.
				c.setID(NewClientID())
				c.cfg.Logger.Debug("starting again in a less roomy record type", "type", rec.String())
				if name, err = named(); err != nil {
					return nil, err
				}
			}
			c.idMu.Lock()
			c.first = rec
			c.idMu.Unlock()
		}
	}
	return buildQuery(name, rec)
}

// strayPoll is a poll in records of type rec under a client ID of no
// session: what a link asks a resolver to tell whether it carries the
// type, touching no session.
func (c *ClientConn) strayPoll(rec uint16) ([]byte, error) {
	payload := c.cfg.Profile.AppendUpstream(nil, NewClientID(), false, nil)
	name, err := c.shape.encode(payload, c.cfg.Zone)
	if err != nil {
		return nil, err
	}
	return buildQuery(name, Record(rec))
}

// How often a link looks whether its answers still have room for the
// packets of its session, and for how long they must have had none.
const (
	roomEvery = 250 * time.Millisecond
	roomAfter = 750 * time.Millisecond
)

// Outgrown implements transport.Outgrower.
func (c *ClientConn) Outgrown() <-chan struct{} { return c.outgrown }

// roomLoop looks whether a resolver in use still carries the record type
// the server sized its packets by. Once none does, no answer has room for
// a packet of the size the session fills, and the server cannot make its
// session's packets smaller: the session is to be made anew over another
// link, under an ID, and in a type, of its own.
func (c *ClientConn) roomLoop() {
	defer c.wg.Done()
	tick := time.NewTicker(roomEvery)
	defer tick.Stop()
	var since time.Time
	for {
		select {
		case <-c.closed:
			return
		case <-tick.C:
		}
		if !c.heard.Load() {
			continue
		}
		c.idMu.Lock()
		made := c.first
		c.idMu.Unlock()
		now := Record(c.chooser.RoomiestRecord())
		switch {
		case made == 0 || now == 0 || !roomier(made, now):
			since = time.Time{}
			continue
		case since.IsZero():
			since = time.Now()
			continue
		case time.Since(since) < roomAfter:
			continue
		}
		c.cfg.Logger.Info("no resolver in use carries the record type this connection was made in: its packets fit no answer any more",
			"made in", made.String(), "carried now", now.String())
		close(c.outgrown)
		return
	}
}

// dropOwedPolls forgets the polls owed for answers that carried data.
func (c *ClientConn) dropOwedPolls() {
	for {
		select {
		case <-c.poll:
		default:
			return
		}
	}
}

// recvLoop unpacks responses into the incoming queue. Each response that
// carried data earns an immediate poll, so the number of queries in flight
// grows with the rate the server is sending at.
func (c *ClientConn) recvLoop() {
	defer c.wg.Done()
	buf := make([]byte, maxMessageSize)
	taken := newRecent()
	for {
		n, _, err := c.link.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				c.shutdown()
				return
			}
			select {
			case <-c.closed:
				return
			case <-time.After(10 * time.Millisecond): // no hot loop on a failing link
			}
			c.cfg.Logger.Debug("dns link read failed", "err", err)
			continue
		}

		payload, question, rec, room, err := c.parse(buf[:n])
		if err != nil {
			continue
		}
		packets, err := c.cfg.Profile.ParseDownstream(payload)
		if err != nil {
			continue
		}
		if len(packets) == 0 {
			// The server had nothing waiting when it answered: the polls
			// still owed for more would only go back and forth empty, for
			// seconds where the resolvers' budgets pace them. What comes
			// later rides on a query the server holds, or the next poll.
			c.dropOwedPolls()
			continue
		}
		if packets = taken.fresh(question, packets); len(packets) == 0 {
			// The slower answer of a query and its twin: its packets came
			// in with the first, and it owes no poll.
			continue
		}
		c.heard.Store(true)
		src := c.source()
		for _, p := range packets {
			src.Input(p)
		}
		// One more query in flight for an answer the server filled: it
		// has more waiting than the queries now under way carry.
		owed := 1
		if room > 0 && len(payload) >= rec.capacity(room)*6/10 {
			owed = 2
		}
		for range owed {
			select {
			case c.poll <- struct{}{}:
			default:
			}
		}
	}
}

// parse is parseAnswer for an answer under any of the link's zones, with what its question
// asked about before the zone (questionData).
func (c *ClientConn) parse(resp []byte) (payload []byte, question string, rec Record, room int, err error) {
	question, z, err := questionData(resp, c.zones)
	if err != nil {
		return nil, "", 0, 0, err
	}
	payload, rec, room, err = parseAnswer(resp, z)
	return payload, question, rec, room, err
}

// recentAnswers is how many answered queries are remembered, to tell the
// answer to a twin query from its pair's.
const recentAnswers = 128

// recent remembers the last queries answered, by their names, and the
// packets their answers carried. A query and its twin share a name, and
// their answers carry the same packets, or the twin's some of them (it
// was asked in a less roomy type), or, where the server no longer had its
// pair's answer, others: what was not taken with the first is taken with
// the second. Packets are told apart only within the answers to one name:
// a packet sent again, alike, comes in the answer to another query.
type recent struct {
	seed  maphash.Seed
	ring  [recentAnswers]uint64 // names, the oldest replaced first
	held  int                   // how many of ring are names
	next  int
	taken map[uint64][]uint64 // name → its answers' packets
}

func newRecent() *recent {
	return &recent{seed: maphash.MakeSeed(), taken: make(map[uint64][]uint64, recentAnswers)}
}

// fresh returns those of packets, the answer to the query named question,
// not taken with an earlier answer to it, and remembers them taken.
func (r *recent) fresh(question string, packets [][]byte) [][]byte {
	q := maphash.String(r.seed, question)
	had, known := r.taken[q]
	if !known {
		if r.held == recentAnswers {
			delete(r.taken, r.ring[r.next])
		} else {
			r.held++
		}
		r.ring[r.next] = q
		r.next = (r.next + 1) % recentAnswers
	}
	var out [][]byte
	for _, p := range packets {
		h := maphash.Bytes(r.seed, p)
		if slices.Contains(had, h) {
			continue
		}
		had = append(had, h)
		out = append(out, p)
	}
	r.taken[q] = had
	return out
}
