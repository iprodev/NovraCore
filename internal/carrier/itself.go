// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iprodev/novracore/hellos"
	"github.com/iprodev/novracore/internal/phase"
	"github.com/iprodev/novracore/internal/sockmark"
)

// The tunnel's server answers DNS queries on port 53 itself. Where a network lets a query
// go to it, no resolver is needed between: none that limits how much it is asked, bans who
// asks more, or is closed. So a pool given the server's address asks the server itself
// beside its resolvers, within the same session: a query is a query, whichever way it came,
// and one that went both ways the server answers alike (transport.Twinner).
//
//   - From the first query on, each goes to the resolvers, as without it, and to the server
//     too: over UDP, and over TCP where nothing came of that. Nothing waits for it.
//   - Once the server answers, the queries go there, and to the resolvers only now and then,
//     by which they stay known. How many are out at once is what the line brings (window):
//     no service's budget, nor that of all together. One that is lost is asked again.
//   - When it falls silent, the queries go both ways again, and what it has not answered goes
//     to the resolvers at once: the server still has the answers. Silent for longer, it is
//     left, and asked again after a while.
//
// Its queries go under names of others' (names), not the tunnel's zone, which no one between
// has then seen; and by which an operator that takes the queries on port 53 to a resolver of
// its own is told: that resolver knows nothing of the tunnel under them. An answer without
// the tunnel says no more than that another answered, or that someone answers before the
// server does: the server's own is waited for past it.

// ItselfPort is the port the server is asked itself at: the one port a network that lets
// DNS through lets through.
const ItselfPort = 53

const (
	itselfUDP = "udp"
	itselfTCP = "tcp"
)

const (
	// The server is asked over TCP too once itsTCPAfter has gone by with no answer over
	// UDP, or at once when that was refused, or answered by another.
	itsTCPAfter = time.Second
	// itsGiveUp is how long it is asked without an answer before it is left; once it was
	// answering, itsFallen.
	itsGiveUp = 4 * time.Second
	itsFallen = 3 * time.Second
	// itsLate is how long an answer is waited for.
	itsLate = 5 * time.Second
	// itsHold is how long the server holds a query it has nothing for, when no newer comes.
	itsHold = time.Second
	// itsTries is how often one query is asked, over as long as itsLate.
	itsTries = 4
	// itsEarly is how often it is waited longer for one that was passed, since the answer
	// came after all.
	itsEarly = 3
	// itsCopies is how many queries are out to it while it is not known to answer.
	itsCopies = 16

	// A UDP socket is asked over itsSocketQueries times, but for itsSocketLeast at least,
	// and for itsSocketLives at most; and itsSockets are used at once. One for each query,
	// as to a resolver, would fill the table of a home's router, or what an operator allows
	// one subscriber, within a minute. One is left at once when itsSocketLost queries in a
	// row were lost over it: there are networks that stop what goes from one port to
	// another after so many packets.
	itsSockets       = 3
	itsSocketQueries = 64
	itsSocketLeast   = 2 * time.Second
	itsSocketLives   = 15 * time.Second
	itsSocketLost    = 4

	// itsStreams is how many TCP connections it is asked over at most; another is opened
	// when each has itsStreamDepth queries under way.
	itsStreams     = 4
	itsStreamDepth = 16

	// While it answers, a query goes to a resolver too every itsResolvers, and every
	// itsResolversLater once that has gone on for itsResolversFor.
	itsResolvers      = 2 * time.Second
	itsResolversLater = 10 * time.Second
	itsResolversFor   = 20 * time.Second

	// itsWithout is how often it is asked again while no resolver answers.
	itsWithout = 15 * time.Second
)

// ItselfAgain is after how long the server itself is asked again on a network where it did
// not answer, each time in turn; itsAgain, where it did before.
var ItselfAgain = []time.Duration{30 * time.Minute, 2 * time.Hour, 12 * time.Hour}

var itsAgain = []time.Duration{3 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 30 * time.Minute}

// itsState is what is known of the server itself.
type itsState int

const (
	itsClosed itsState = iota // it does not answer: not asked, until until
	itsAsking                 // not known yet
	itsOpen                   // it answers
	itsDoubt                  // it did, and is silent
)

// ItselfConfig says how a carrier asks the tunnel's server itself.
type ItselfConfig struct {
	Addr netip.AddrPort
	// Names are the names of others' it is asked under.
	Names []string
	// Over is over what it answered on this network before ("udp", "tcp"), if it did;
	// Until, until when it is not asked, as it did not, Fails times in a row.
	Over  string
	Until time.Time
	Fails int
}

// ItselfStats is what came of asking the server itself.
type ItselfStats struct {
	// Asked is that it was; Open that it answers now, over Over; Opened that it did at any
	// time.
	Asked, Open, Opened bool
	Over                string
	// At is when it last began to answer, or no longer did.
	At time.Time
	// Took is how long after it was first asked it first answered; RTT its round trip.
	Took, RTT time.Duration
	// Why is what came of it where it does not answer; Again when it is asked again, and
	// Fails how often in a row it did not where it never did.
	Why            string
	Again          time.Time
	Fails          int
	Sent, Answered uint64
}

// ItselfKey is how the DNS way of a link says where the tunnel's server is asked itself, and
// under which names, if not under those that come with Novra: as a resolver that is none of
// the way's, among the record types it gives for them ("records"). Every version reads that,
// and those that do not ask the server itself leave it: an option of its own would lose them
// the way.
func ItselfKey(addr netip.AddrPort, names []string) string {
	at := addr.String()
	if addr.Port() == ItselfPort {
		if at = addr.Addr().String(); addr.Addr().Is6() && len(names) > 0 {
			at = "[" + at + "]"
		}
	}
	if len(names) == 0 {
		return at
	}
	return "https://" + at + "/" + strings.Join(names, ",")
}

// ParseItselfKey reads what ItselfKey writes.
func ParseItselfKey(key string) (addr netip.AddrPort, names []string, err error) {
	e, err := ParseResolver(key)
	if err != nil {
		return netip.AddrPort{}, nil, err
	}
	switch {
	case e.Scheme == SchemeUDP:
		return e.Addr, nil, nil
	case e.Scheme != SchemeHTTPS || e.Host != "":
		return netip.AddrPort{}, nil, fmt.Errorf("%w: %q is not the tunnel's server", ErrBadResolver, key)
	}
	names = strings.Split(strings.ToLower(strings.TrimPrefix(e.Path, "/")), ",")
	if err := hellos.CheckDNS(names); err != nil {
		return netip.AddrPort{}, nil, fmt.Errorf("%w: %q: %v", ErrBadResolver, key, err)
	}
	if addr = e.Addr; addr.Port() == SchemeHTTPS.DefaultPort() {
		addr = netip.AddrPortFrom(addr.Addr(), ItselfPort)
	}
	return addr, names, nil
}

// Why the server itself did not answer.
const (
	ItselfSilent  = "no answer"
	ItselfRefused = "refused"
	ItselfOther   = "answered by another"
	ItselfFell    = "fell silent"
)

// asked is a query out to the server itself.
type asked struct {
	msg   []byte // as the wire wrote it
	keys  []question
	first time.Time
	sent  time.Time // the last time
	tries int
	over  string // what it went over the last time; "" for more than one
	st    *itsStream
	sock  *itsSocket
	// passed is when the answer to a query sent after it over the same socket came first;
	// behind, over another, whose way may be another too; next, when the next query was
	// sent, until when the server may hold this one.
	passed, behind, next time.Time
}

// itself asks the tunnel's server itself, for a pool.
type itself struct {
	p     *pool
	addr  netip.AddrPort
	names []string
	log   *slog.Logger
	// dialTCP and dialUDP reach the server, but in tests.
	dialTCP func(ctx context.Context) (net.Conn, error)
	dialUDP func(ctx context.Context) (net.Conn, error)

	wake chan struct{} // the loop is to look sooner than it would
	free chan struct{} // room for a query, or another state

	mu     sync.Mutex
	rename func(query []byte, name string) ([]byte, error)
	state  itsState
	since  time.Time // when it came to it
	until  time.Time // closed until
	fails  int       // how often it was asked in vain since it last answered
	armed  time.Time // when the loop looks next

	out   map[question]*asked
	order []*asked // those out, by when each was last sent
	late  *asked   // the last one sent
	given []*asked // those left to the resolvers: an answer may still come
	win   *window

	socks    []*itsSocket
	streams  []*itsStream
	dialing  bool
	refused  bool // over UDP
	dead     bool // over TCP: refused, or it cannot be reached
	others   int  // answers without the tunnel
	nextName int
	good     []string // names it was answered under

	over      string // over what it answers
	last      time.Time
	srtt      time.Duration
	early     int       // how often a query was asked again too early, up to itsEarly
	begun     time.Time // when it was first asked
	resolvers time.Time // when a query last went to a resolver too
	stats     ItselfStats
	changed   func(ItselfStats) // told of each change of its state, by the loop
	tell      bool
}

// itsSocket is a UDP socket the server is asked over.
type itsSocket struct {
	conn net.Conn
	used int
	lost int // in a row
	at   time.Time
}

// itsStream is a TCP connection it is asked over.
type itsStream struct {
	conn net.Conn
	out  chan []byte
	load int
	gone bool
}

func newItself(p *pool, cfg ItselfConfig, log *slog.Logger) *itself {
	s := &itself{
		p: p, addr: netip.AddrPortFrom(cfg.Addr.Addr().Unmap(), cfg.Addr.Port()), names: slices.Clone(cfg.Names), log: log,
		wake: make(chan struct{}, 1), free: make(chan struct{}, 1),
		out: map[question]*asked{}, win: newWindow(),
		over: cfg.Over, until: cfg.Until, fails: cfg.Fails,
	}
	s.dialTCP = func(ctx context.Context) (net.Conn, error) {
		return sockmark.Dialer().DialContext(ctx, "tcp", s.addr.String())
	}
	s.dialUDP = func(ctx context.Context) (net.Conn, error) { return sockmark.DialUDP(ctx, s.addr) }
	// Where it is not to be asked yet, that is looked at now and then.
	s.since = time.Now()
	s.armed = s.since.Add(itsWithout / 3)
	poke(s.wake)
	return s
}

// begin asks from now on, unless it is not to be asked yet; with s.mu held.
func (s *itself) beginLocked(now time.Time) {
	if s.begun.IsZero() {
		s.begun = now
		s.stats.Asked = true
	}
	s.setLocked(itsAsking, now)
	s.refused, s.dead, s.others, s.early = false, false, 0, 0
	// Where it answered over TCP before, that is not waited for.
	if s.over == itselfTCP {
		s.connectLocked()
	}
	s.armLocked(now.Add(itsTCPAfter))
}

func (s *itself) setLocked(state itsState, now time.Time) {
	s.state, s.since = state, now
	poke(s.free)
}

// poke puts a token in c, if it has none.
func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// armLocked has the loop look at at, if it would not sooner.
func (s *itself) armLocked(at time.Time) {
	if s.armed.IsZero() || at.Before(s.armed.Add(-2*time.Millisecond)) {
		s.armed = at
		poke(s.wake)
	}
}

// may reports whether the server is to be asked a query now, that was not asked yet (went);
// whether that is enough, no resolver being needed; and whether it is only that there is no
// room now: then the query waits for some (free).
func (s *itself) may(now time.Time, went bool) (asks, enough, full bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rename == nil {
		return false, false, false
	}
	switch {
	case s.state == itsClosed && !s.stats.Asked && !now.Before(s.until):
		s.beginLocked(now)
	case s.state == itsClosed:
		return false, false, false
	}
	if went {
		return false, s.state == itsOpen, false
	}
	if s.state == itsOpen {
		if len(s.order) >= s.win.room() {
			s.win.filled()
			// Where nothing comes any more, those out may all be lost: one more is asked,
			// whose answer says so.
			if at := s.quietLocked(); now.Before(at) {
				s.armLocked(at)
				return false, false, true
			}
		}
	} else if s.outLocked() >= itsCopies {
		return false, false, false
	}
	return true, s.state == itsOpen, false
}

// ask asks the server msg, as may said that it may be.
func (s *itself) ask(msg []byte, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == itsClosed {
		return
	}
	a := &asked{msg: slices.Clone(msg), first: now}
	s.order = append(s.order, a)
	s.postLocked(a, now)
}

// outLocked is how many queries are out that were asked since its state is what it is.
func (s *itself) outLocked() int {
	n := 0
	for _, a := range s.order {
		if !a.sent.Before(s.since) {
			n++
		}
	}
	return n
}

// postLocked sends a: over what the server answers over, under a name it was answered under;
// or, while that is not known, over UDP under two names, and over TCP where it is reached.
func (s *itself) postLocked(a *asked, now time.Time) {
	if s.late != nil && s.late != a && s.late.next.IsZero() {
		s.late.next = now
	}
	s.late = a
	a.sent, a.passed, a.behind, a.next, a.sock = now, time.Time{}, time.Time{}, time.Time{}, nil
	a.tries++
	s.stats.Sent++
	if s.state == itsOpen {
		a.over = s.over
		name := s.good[rand.IntN(len(s.good))]
		if s.over == itselfTCP {
			s.streamLocked(a, name)
		} else {
			s.socketLocked(a, name, now)
		}
		if n := s.waitsLocked(); n != 0 {
			s.armLocked(now.Add(n))
		}
		return
	}
	a.over = ""
	for range min(2, len(s.names)) {
		name := s.names[s.nextName%len(s.names)]
		s.nextName++
		if !s.refused {
			s.socketLocked(a, name, now)
		}
		if len(s.streams) > 0 {
			s.streamLocked(a, name)
		}
	}
}

// under is a's query under name, by which its answer is known from now on.
func (s *itself) underLocked(a *asked, name string) []byte {
	query, err := s.rename(a.msg, name)
	if err != nil {
		return nil
	}
	q, err := parseQuestion(query)
	if err != nil {
		return nil
	}
	if !slices.Contains(a.keys, q) {
		a.keys = append(a.keys, q)
	}
	s.out[q] = a
	return query
}

// socketLocked sends a under name over a UDP socket.
func (s *itself) socketLocked(a *asked, name string, now time.Time) {
	query := s.underLocked(a, name)
	if query == nil {
		return
	}
	s.socks = slices.DeleteFunc(s.socks, func(k *itsSocket) bool {
		age := now.Sub(k.at)
		old := k.used >= itsSocketQueries && age >= itsSocketLeast || age >= itsSocketLives || k.lost >= itsSocketLost
		if old {
			// Its last answers are still on their way.
			time.AfterFunc(itsLate, func() { k.conn.Close() })
		}
		return old
	})
	var k *itsSocket
	if len(s.socks) >= itsSockets {
		k = s.socks[rand.IntN(len(s.socks))]
	} else {
		conn, err := s.dialUDP(s.p.ctx)
		if err != nil {
			s.refusedLocked(now)
			return
		}
		k = &itsSocket{conn: conn, at: now}
		s.socks = append(s.socks, k)
		if !s.p.spawn(func() { s.readSocket(k) }) {
			conn.Close()
			return
		}
	}
	k.used++
	a.sock = k
	if _, err := k.conn.Write(query); err != nil && !errors.Is(err, net.ErrClosed) {
		s.refusedLocked(now)
	}
}

// refusedLocked notes that the server cannot be asked over UDP here.
func (s *itself) refusedLocked(now time.Time) {
	s.refused = true
	s.armLocked(now)
}

func (s *itself) readSocket(k *itsSocket) {
	stop := context.AfterFunc(s.p.ctx, func() { k.conn.Close() })
	defer stop()
	defer k.conn.Close()
	buf := make([]byte, udpBufferSize)
	for {
		n, err := k.conn.Read(buf)
		if err == nil {
			s.took(slices.Clone(buf[:n]), itselfUDP)
			continue
		}
		if errors.Is(err, net.ErrClosed) || s.p.ctx.Err() != nil {
			return
		}
		// Its port is said to be closed.
		s.mu.Lock()
		s.socks = slices.DeleteFunc(s.socks, func(o *itsSocket) bool { return o == k })
		if s.state != itsClosed && !(s.state == itsOpen && s.over == itselfTCP) {
			s.refusedLocked(time.Now())
		}
		s.mu.Unlock()
		return
	}
}

// connectLocked opens a TCP connection to the server, if there is room for one and none is
// being opened.
func (s *itself) connectLocked() {
	if s.dialing || s.dead || len(s.streams) >= itsStreams {
		return
	}
	s.dialing = true
	started := s.p.spawn(func() {
		ctx, cancel := context.WithTimeout(s.p.ctx, dialTimeout)
		conn, err := s.dialTCP(ctx)
		cancel()
		now := time.Now()
		s.mu.Lock()
		s.dialing = false
		if err != nil || s.state == itsClosed {
			if err == nil {
				conn.Close()
			} else if len(s.streams) == 0 {
				s.dead = true
				s.armLocked(now)
			}
			s.mu.Unlock()
			return
		}
		st := &itsStream{conn: conn, out: make(chan []byte, windowMost)}
		if !s.p.spawn(func() { s.readStream(st) }) {
			conn.Close()
			s.mu.Unlock()
			return
		}
		s.p.spawn(func() { s.writeStream(st) })
		s.streams = append(s.streams, st)
		if s.state != itsOpen {
			// What is out goes over it too.
			for _, a := range s.order {
				a.tries++
				s.streamLocked(a, s.names[s.nextName%len(s.names)])
				s.nextName++
			}
		}
		s.mu.Unlock()
	})
	if !started {
		s.dialing = false
	}
}

// streamLocked sends a under name over the TCP connection with the fewest queries under way,
// and has another opened when each has many.
func (s *itself) streamLocked(a *asked, name string) {
	query := s.underLocked(a, name)
	if query == nil || len(s.streams) == 0 {
		return
	}
	st := slices.MinFunc(s.streams, func(a, b *itsStream) int { return a.load - b.load })
	if st.load >= itsStreamDepth {
		s.connectLocked()
	}
	frame := make([]byte, 2, 2+len(query))
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	select {
	case st.out <- append(frame, query...):
		st.load++
	default:
	}
	a.st = st
}

func (s *itself) writeStream(st *itsStream) {
	for frame := range st.out {
		// More than one waiting goes in one write.
		for more := true; more; {
			select {
			case next, ok := <-st.out:
				if !ok {
					more = false
					break
				}
				frame = append(frame, next...)
			default:
				more = false
			}
		}
		st.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := st.conn.Write(frame); err != nil {
			st.conn.Close() // the reader sees to the rest
			return
		}
	}
}

func (s *itself) readStream(st *itsStream) {
	stop := context.AfterFunc(s.p.ctx, func() { st.conn.Close() })
	defer stop()
	r := bufio.NewReader(st.conn)
	var size [2]byte
	for {
		st.conn.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := io.ReadFull(r, size[:]); err != nil {
			break
		}
		msg := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(r, msg); err != nil {
			break
		}
		s.mu.Lock()
		st.load = max(st.load-1, 0)
		s.mu.Unlock()
		s.took(msg, itselfTCP)
	}
	st.conn.Close()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streams = slices.DeleteFunc(s.streams, func(o *itsStream) bool { return o == st })
	close(st.out)
	if s.p.ctx.Err() != nil || s.state == itsClosed {
		return
	}
	if s.state == itsOpen && s.over == itselfTCP {
		// What was out over it is asked again over another; where there is none, it is
		// looked into at once.
		if len(s.streams) == 0 {
			s.doubtLocked(now)
			return
		}
		for _, a := range slices.Clone(s.order) {
			if a.st == st {
				s.againLocked(a, now)
			}
		}
	}
}

// took takes resp, which came over over: the answer to a query out, or one to none.
func (s *itself) took(resp []byte, over string) {
	q, err := parseQuestion(resp)
	if err != nil || resp[2]&0x80 == 0 {
		return
	}
	s.p.hears(phase.Outside)
	s.p.rmu.Lock()
	valid, carried := s.p.valid, s.p.carried
	s.p.rmu.Unlock()
	mine := valid == nil || valid(resp)
	brought := mine && (carried == nil || carried(resp))
	now := time.Now()
	s.mu.Lock()
	a := s.out[q]
	if a == nil || s.state == itsClosed {
		s.mu.Unlock()
		return
	}
	if !mine {
		if s.others++; s.state != itsOpen && over == itselfUDP {
			s.armLocked(now) // over TCP at once
		}
		s.mu.Unlock()
		return
	}
	s.stats.Answered++
	trip, sure := now.Sub(a.sent), a.tries == 1 // or it may be the answer to the first
	// The server holds a query it has nothing for till the next one comes.
	held := trip
	if !a.next.IsZero() {
		held = a.next.Sub(a.sent)
	}
	held = min(held, itsHold, max(trip-s.win.base.Duration, 0))
	if brought && sure {
		if s.srtt == 0 {
			s.srtt = trip - held
		} else {
			s.srtt += (trip - held - s.srtt) / 8
		}
	}
	name := ""
	for _, n := range s.names {
		if len(q.name) > len(n)+2 && q.name[len(q.name)-len(n)-1:] == n+"." {
			name = n
		}
	}
	if name != "" && !slices.Contains(s.good, name) {
		s.good = append(s.good, name)
	}
	first := false
	if s.state != itsOpen {
		if first = s.stats.Took == 0; first {
			s.stats.Took = max(now.Sub(s.begun), time.Millisecond)
		}
		s.openLocked(over, now)
	}
	s.last = now
	s.win.came(now, a.sent, held, sure)
	switch {
	case sure:
		if a.sock != nil {
			a.sock.lost = 0
		}
		s.passedLocked(a, now)
	case trip < s.win.base.Duration && over == itselfUDP:
		s.early = min(s.early+1, itsEarly) // the first was not lost, only late
	}
	s.dropLocked(a)
	s.mu.Unlock()
	poke(s.free)
	select {
	case s.p.responses <- resp:
	default:
	}
}

// openLocked takes it that the server answers, over over.
func (s *itself) openLocked(over string, now time.Time) {
	was := s.state
	if len(s.good) == 0 {
		s.good = slices.Clone(s.names)
	}
	s.fails, s.until, s.stats.Again, s.stats.Fails = 0, time.Time{}, time.Time{}, 0
	for _, a := range s.order {
		a.over = over
	}
	fell := was == itsDoubt && s.over == over
	s.over = over
	s.setLocked(itsOpen, now)
	if fell {
		return // it was only a moment
	}
	s.win = newWindow()
	s.stats.Open, s.stats.Opened, s.stats.Over, s.stats.At = true, true, over, now
	s.log.Info("the server itself answers DNS queries here: most go to it", "over", over)
	s.tellLocked()
}

func (s *itself) tellLocked() {
	s.tell = s.changed != nil
	poke(s.wake)
}

// dropLocked takes a out: it was answered, or is given up.
func (s *itself) dropLocked(a *asked) {
	for _, k := range a.keys {
		if s.out[k] == a {
			delete(s.out, k)
		}
	}
	for _, l := range []*[]*asked{&s.order, &s.given} {
		if i := slices.Index(*l, a); i >= 0 {
			*l = slices.Delete(*l, i, i+1)
		}
	}
}

// passedLocked notes that those sent before a over UDP are still out while a is answered:
// the server answers a query at once when a newer one comes, so they are late or lost. a was
// asked once: of one asked again it is not known which time was answered, and those asked in
// between are not to be taken for lost, and asked again, one after the other.
func (s *itself) passedLocked(a *asked, now time.Time) {
	if s.over != itselfUDP {
		return
	}
	for _, o := range s.order {
		if o == a {
			return
		}
		if o.over != itselfUDP {
			continue
		}
		if o.sock == a.sock && o.passed.IsZero() {
			o.passed = now
		} else if o.behind.IsZero() {
			o.behind = now
		} else {
			continue
		}
		s.armLocked(s.lostLocked(o))
	}
}

// lostLocked is when a is lost, if no answer comes; the zero time if it is not known to be
// late.
func (s *itself) lostLocked(a *asked) (at time.Time) {
	late := time.Duration(1+s.early) * max(s.srtt/4, 30*time.Millisecond)
	if !a.passed.IsZero() {
		at = a.passed.Add(late)
	}
	if !a.behind.IsZero() {
		if t := a.behind.Add(max(late, s.srtt)); at.IsZero() || t.Before(at) {
			at = t
		}
	}
	return at
}

// againLocked asks a once more, unless it was often enough.
func (s *itself) againLocked(a *asked, now time.Time) {
	if a.tries >= itsTries || now.Sub(a.first) >= itsLate {
		s.dropLocked(a)
		return
	}
	if i := slices.Index(s.order, a); i >= 0 {
		s.order = append(slices.Delete(s.order, i, i+1), a)
	}
	s.postLocked(a, now)
}

// quietLocked is when it is quiet for longer than an answer takes: since the last one came,
// and the last query went.
func (s *itself) quietLocked() time.Time {
	from := s.last
	if s.late != nil && s.late.sent.After(from) {
		from = s.late.sent
	}
	return from.Add(s.srtt + max(s.srtt/4, 100*time.Millisecond))
}

// waitsLocked is after how long from now it is silent, if nothing comes: a query is answered
// once another came after it, or the server held it long enough; and one may have been lost.
// 0 with none out.
func (s *itself) waitsLocked() time.Duration {
	if len(s.order) == 0 {
		return 0
	}
	from := s.order[0].sent.Add(itsHold)
	if len(s.order) > 2 && s.order[2].sent.Before(from) {
		from = s.order[2].sent
	}
	if s.last.After(from) {
		from = s.last
	}
	trip := min(max(2*s.win.base.Duration, s.srtt*3/2), 1200*time.Millisecond) + 300*time.Millisecond
	if s.over == itselfTCP {
		trip += 500 * time.Millisecond // it may have to send something again
	}
	return max(time.Until(from.Add(trip)), time.Millisecond)
}

// doubtLocked takes it that the server is silent: from now on the queries go to the
// resolvers too, and to it over other sockets, and over TCP.
func (s *itself) doubtLocked(now time.Time) {
	s.setLocked(itsDoubt, now)
	s.win.changed, s.win.skips = now, true
	s.win.begin(now)
	s.refused, s.dead, s.others = false, false, 0
	s.closeSocketsLocked()
	s.connectLocked()
	s.armLocked(now)
}

func (s *itself) closeSocketsLocked() {
	for _, k := range s.socks {
		// Its answers may still come: then it was only a moment.
		time.AfterFunc(itsLate, func() { k.conn.Close() })
	}
	s.socks = nil
}

// closeLocked leaves the server.
func (s *itself) closeLocked(now time.Time, why string) {
	s.setLocked(itsClosed, now)
	s.closeSocketsLocked()
	for _, st := range s.streams {
		st.conn.Close()
	}
	s.order, s.given, s.out = nil, nil, map[question]*asked{}
	again := ItselfAgain
	if s.stats.Opened {
		again = itsAgain
		if why == ItselfSilent {
			why = ItselfFell
		}
	}
	if s.until = now.Add(again[min(s.fails, len(again)-1)]); s.stats.Opened {
		s.fails++
	} else if s.p.noneAnswers(now, itsLate) {
		// Nothing else goes through either: that says nothing of it.
		s.until = now.Add(itsWithout)
	} else {
		s.fails++
		s.stats.Fails = s.fails
	}
	said := s.stats.Open || s.stats.Why != why
	s.stats.Open, s.stats.Why, s.stats.At, s.stats.Again = false, why, now, s.until
	if said {
		s.log.Info("the server itself does not answer DNS queries here: they go through resolvers", "why", why)
	}
	s.tellLocked()
}

// whyLocked is why it does not answer, as it looks.
func (s *itself) whyLocked() string {
	switch {
	case s.others > 0:
		return ItselfOther
	case s.refused && s.dead:
		return ItselfRefused
	}
	return ItselfSilent
}

// loop looks at what is due.
func (s *itself) loop() {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-s.p.ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
		now := time.Now()
		var give [][]byte
		s.mu.Lock()
		if !s.armed.IsZero() && !now.Before(s.armed) {
			s.armed = time.Time{}
			var due time.Time
			if due, give = s.lookLocked(now); !due.IsZero() {
				s.armLocked(due)
			}
		}
		wait := time.Hour
		if !s.armed.IsZero() {
			wait = max(time.Until(s.armed), time.Millisecond)
		}
		tell, stats := s.tell, s.stats
		s.tell, stats.RTT = false, s.srtt
		s.mu.Unlock()
		t.Reset(wait)
		if tell {
			s.changed(stats)
		}
		for _, msg := range give {
			if !s.p.copy(msg, now) {
				break // what the resolvers' budgets leave; the session sends the rest again
			}
		}
	}
}

// lookLocked does what is due at now, and returns when to look next, and what is to go to
// the resolvers.
func (s *itself) lookLocked(now time.Time) (due time.Time, give [][]byte) {
	soonest := func(at time.Time) {
		if due.IsZero() || at.Before(due) {
			due = at
		}
	}
	switch s.state {
	case itsClosed:
		return s.closedLocked(now), nil
	case itsAsking, itsDoubt:
		lasts, tcp := itsGiveUp, itsTCPAfter
		if s.state == itsDoubt {
			lasts = itsFallen
		}
		if s.refused || s.others > 0 {
			tcp = 0
		}
		switch gone := now.Sub(s.since); {
		case gone >= lasts, s.refused && s.dead:
			s.closeLocked(now, s.whyLocked())
			return s.closedLocked(now), nil
		case gone >= tcp && len(s.streams) == 0:
			s.connectLocked()
		case gone < tcp:
			soonest(s.since.Add(tcp))
		}
		soonest(s.since.Add(lasts))
		if s.state == itsDoubt {
			s.order = slices.DeleteFunc(s.order, func(a *asked) bool {
				left := a.sent.Before(s.since)
				if left {
					s.given = append(s.given, a)
					give = append(give, a.msg)
				}
				return left
			})
		}
	case itsOpen:
		for _, a := range slices.Clone(s.order) {
			switch at := s.lostLocked(a); {
			case a.over != itselfUDP || at.IsZero():
			case now.Before(at):
				soonest(at)
			default:
				s.win.lost(a.sent)
				if a.sock != nil {
					a.sock.lost++
				}
				s.againLocked(a, now)
			}
		}
		if s.over == itselfUDP && s.refused {
			s.doubtLocked(now)
			return s.lookLocked(now)
		}
		if n := s.waitsLocked(); n > 0 {
			if n <= time.Millisecond {
				s.doubtLocked(now)
				return s.lookLocked(now)
			}
			soonest(now.Add(n))
		}
		poke(s.free)
	}
	// Those out for too long are no longer waited for.
	for _, a := range slices.Concat(s.order, s.given) {
		if now.Sub(a.sent) >= itsLate {
			s.dropLocked(a)
		} else {
			soonest(a.sent.Add(itsLate + time.Second))
		}
	}
	return due, give
}

// closedLocked asks the server again where it is time to, and returns when to look next.
func (s *itself) closedLocked(now time.Time) time.Time {
	if s.rename == nil {
		return time.Time{} // no wire that asks under other names
	}
	due := !s.until.IsZero() && !now.Before(s.until)
	if due || now.Sub(s.since) >= itsWithout && s.p.noneAnswers(now, itsWithout) {
		s.beginLocked(now)
		return s.armed
	}
	next := now.Add(itsWithout / 3)
	if !s.until.IsZero() && s.until.Before(next) {
		next = s.until
	}
	return next
}

// ItselfWire is what the wire knows of the queries the server is asked with.
type ItselfWire struct {
	// Query makes one of no session.
	Query func() ([]byte, error)
	// Rename writes it under another name; Valid tells an answer to such a one that is the
	// tunnel's.
	Rename func(query []byte, name string) ([]byte, error)
	Valid  func(resp []byte) bool
}

// AskItself asks the tunnel's server itself with queries of no session, until it answers, is
// given up or ctx is done, and says what came of it.
func AskItself(ctx context.Context, cfg ItselfConfig, w ItselfWire) ItselfStats {
	cfg.Until = time.Time{}
	p := newPool(nil, poolConfig{timeout: defaultQueryTimeout, twins: TwinsOff, itself: cfg, log: slog.New(slog.DiscardHandler)})
	defer p.Close()
	if p.its == nil {
		return ItselfStats{}
	}
	phase.Listen(ctx, p.whoAnswered)
	p.RenameWith(w.Rename)
	p.ChooseRecords(nil, w.Valid)
	next := time.NewTimer(0)
	defer next.Stop()
	for {
		select {
		case <-ctx.Done():
			return p.its.now()
		case <-p.its.free:
		case <-next.C:
			if query, err := w.Query(); err == nil {
				p.WriteTo(query, nil)
			}
			next.Reset(400 * time.Millisecond)
		}
		if st := p.its.now(); st.Open || st.Why != "" {
			return st
		}
	}
}

// twins reports whether what the server itself does not answer may be asked again through a
// resolver, for which the server is to keep its answers. Not before it answered: where it
// never does, the server would have more of each segment wait than one, as for a line that
// loses much, and the first seconds bring less.
func (s *itself) twins() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == itsOpen || s.state == itsDoubt
}

// open reports whether the server itself answers, or did a moment ago.
func (s *itself) open() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == itsOpen || s.state == itsDoubt
}

// resolversDue reports whether a query is to go to a resolver too now.
func (s *itself) resolversDue(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	every := itsResolvers
	if now.Sub(s.stats.At) >= itsResolversFor {
		every = itsResolversLater
	}
	if now.Sub(s.resolvers) < every {
		return false
	}
	s.resolvers = now
	return true
}

// now returns what came of it until now.
func (s *itself) now() ItselfStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stats.RTT = s.srtt
	return s.stats
}
