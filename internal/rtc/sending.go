// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/pion/sctp"

	"github.com/iprodev/novracore/internal/bbr"
	quic "github.com/iprodev/novracore/internal/quicgo"
)

// What SCTP has to send, sent as the other ways send.
//
// pion's SCTP halves what it has under way for every packet that is lost, and
// begins again from a single one where nothing was acknowledged for a second: on
// a line that loses two packets in a hundred of itself it comes to a tenth of
// what there is. The ways over TCP and QUIC send by BBR, for which a lost packet
// is no reason to slow down. So do data channels, with a sending between SCTP and
// DTLS. It takes the DATA that SCTP sends over as it comes, and tells SCTP at once
// that it arrived: SCTP's own window and timers have nothing left to say. When a
// packet leaves, which were lost, and that they go again, is settled here, by
// what the far end acknowledges, which SCTP does not get to see.
//
// On the wire nothing is new: the same packets with the same numbers (TSNs), and
// at the far end a browser's SCTP as ever.

const (
	// mtu is how large SCTP's packets are at the most, pion's own; overDTLS is what
	// DTLS adds to one: the record's header, the nonce and the tag of AES-GCM.
	mtu      = 1191
	overDTLS = 13 + 8 + 16
	// sctpHeader is the ports, the tag and the checksum; dataHeader is what is
	// before the bytes of a DATA chunk.
	sctpHeader = 12
	dataHeader = 16
	// payload is how many users' bytes a full packet has.
	payload = mtu - sctpHeader - dataHeader

	// A packet counts as lost once one that left so many after it arrived, or one
	// that left later did and it is late by an eighth of a round trip: as QUIC has
	// it (RFC 9002).
	lostAfter = 3
	lateBy    = 8
	// gapsTold is how many gaps a far end tells of at the least, if there are as many:
	// Chrome of no more than these, the first ones.
	gapsTold = 20
	// probeWait is how long an acknowledgement may take on top of the round trip
	// before the oldest packets are sent once more, without knowing what became of
	// them. Twice in vain is what a bad line does to one in a few, and it is waited as
	// long again; then twice as long each time, up to probeMost.
	probeWait = 25 * time.Millisecond
	probeMost = 2 * time.Second
	// probes is how many packets go then, whatever the window.
	probes = 2

	// A message is what goes in messageTime, one packet at the least and messageMost
	// packets at the most (16 KB, which every browser takes): what is in a message is
	// read at the far end once all of it is there. The next is taken on when no
	// more waits to leave than goes in aheadTime.
	messageTime = 20 * time.Millisecond
	messageMost = 14
	aheadTime   = 10 * time.Millisecond
)

// SCTP's chunks that matter here (RFC 9260; I-DATA, RFC 8260).
const (
	chunkData       = 0
	chunkSACK       = 3
	chunkCookieEcho = 10
	chunkCookieAck  = 11
	chunkIData      = 64
	// flagNow asks the far end to acknowledge at once (RFC 7053).
	flagNow = 8
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// sending is the connection SCTP is given in place of DTLS's.
type sending struct {
	net.Conn // DTLS's

	in     chan []byte   // packets for SCTP, without what was for this
	owed   chan struct{} // SCTP is to be told that what it sent arrived
	wake   chan struct{} // there is something to look at for run
	closed chan struct{}
	once   sync.Once
	err    error // why nothing more is heard; read once in is closed
	began  time.Time

	mu      sync.Mutex
	control *bbr.Control
	soon    chan struct{} // closed as there may be room for more; nil if nobody waits for it
	// The ports and the tag of packets to the far end, and of those to this one.
	there, here [8]byte

	// SCTP sent the far end its cookie, the last word of its handshake but one, and
	// heard nothing of it yet.
	cookie bool

	some     bool   // DATA was taken on
	taken    uint32 // the number of the last that was
	sentTo   uint32 // the last that left
	upTo     uint32 // all up to this one arrived
	top      uint32 // the last the far end said arrived
	mostGaps int    // that it ever told of
	untold   bool   // there may be more after top than it told of
	pieces   []*piece
	fresh    int // of pieces, the first that never left; those before it did
	waits    int // users' bytes in those that never left
	out      int // users' bytes that left and did not arrive, as far as is known
	window   int // of those, as many as the far end takes
	under    int // bytes of packets under way
	again    []*piece
	order    []departure
	number   int64 // of the last departure
	newest   int64 // the last of those known to have arrived
	lastAt   time.Duration
	lateAt   time.Duration // when the next is lost for being late; 0, none
	forced   int           // packets that go whatever the window
	vain     int           // times probed in vain
	srtt     time.Duration
	rttvar   time.Duration
	latest   time.Duration
	soonest  time.Duration
}

// piece is a packet's worth of DATA, chunks with numbers one after another.
type piece struct {
	first, last uint32
	chunks      []byte
	lastChunk   int // where it begins
	user        int // users' bytes
	size        int // of the packet, with DTLS
	state       state
	queued      bool // in again
	number      int64
	at          time.Duration
	mark        quic.PacketMark
	// The departure before the last, and how often it left.
	numberBefore int64
	times        int
}

type state uint8

const (
	waiting  state = iota // never left
	underWay              //
	lost                  // to go again
	arrived               // but not all before it
)

// departure is a piece's leaving; it is over once the piece arrived, or left again.
type departure struct {
	p      *piece
	number int64
}

// before reports whether TSN a comes before b.
func before(a, b uint32) bool { return int32(a-b) < 0 }

func newSending(below net.Conn) *sending {
	s := &sending{Conn: below, in: make(chan []byte, 64), owed: make(chan struct{}, 1), wake: make(chan struct{}, 1),
		closed: make(chan struct{}), began: time.Now().Add(-time.Hour), control: bbr.NewControl(), window: 128 << 10}
	s.control.SetPacketSize(mtu + overDTLS)
	go s.hear()
	go s.run()
	return s
}

// associate sets SCTP up over a DTLS connection, with a sending between them.
func associate(ctx context.Context, conn net.Conn) (*sctp.Association, *sending, error) {
	s := newSending(conn)
	a, err := sctp.ClientContext(ctx, sctp.WithNetConn(s), sctp.WithLoggerFactory(quiet), sctp.WithMaxReceiveBufferSize(receiveBuffer),
		// Its own window is never to be what it waits for. And there is one stream, whose
		// messages nothing is to come between.
		sctp.WithMTU(mtu), sctp.WithMinCwnd(1<<20), sctp.WithEnableInterleaving(false))
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	return a, s, nil
}

func (s *sending) now() time.Duration { return time.Since(s.began) }

func (s *sending) Close() error {
	s.once.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

func poke(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// chunksOf calls do with each chunk of a packet, padding and all; false for a
// packet that is none.
func chunksOf(b []byte, do func(c []byte)) bool {
	for at := sctpHeader; at < len(b); {
		if len(b)-at < 4 {
			return false
		}
		n := int(binary.BigEndian.Uint16(b[at+2:]))
		if n < 4 || n > len(b)-at {
			return false
		}
		end := min(at+(n+3)&^3, len(b))
		do(b[at:end])
		at = end
	}
	return len(b) > sctpHeader
}

// isData reports whether c is a DATA chunk, and how many users' bytes it has.
func isData(c []byte) (user int, ok bool) {
	n := int(binary.BigEndian.Uint16(c[2:])) - dataHeader
	if c[0] == chunkIData {
		n -= 4
	}
	return n, (c[0] == chunkData || c[0] == chunkIData) && n >= 0
}

// packet is a packet of these chunks.
func packet(head [8]byte, chunks ...[]byte) []byte {
	n := sctpHeader
	for _, c := range chunks {
		n += len(c)
	}
	b := append(make([]byte, 0, n), head[:]...)
	b = append(b, 0, 0, 0, 0)
	for _, c := range chunks {
		b = append(b, c...)
	}
	seal(b)
	return b
}

func seal(b []byte) {
	clear(b[8:12])
	binary.LittleEndian.PutUint32(b[8:], crc32.Checksum(b, castagnoli))
}

// Write is given SCTP's packets. What is DATA waits here for its time; all else
// goes at once, and so before it: an acknowledgement does not wait behind what
// this end has to say.
func (s *sending) Write(b []byte) (int, error) {
	select {
	case <-s.closed:
		return 0, net.ErrClosed
	default:
	}
	var data, rest [][]byte
	if !chunksOf(b, func(c []byte) {
		if _, ok := isData(c); ok {
			data = append(data, c)
		} else {
			rest = append(rest, c)
		}
	}) || len(data) == 0 {
		if len(rest) > 0 && rest[0][0] == chunkCookieEcho {
			s.mu.Lock()
			s.cookie = true
			s.mu.Unlock()
		}
		return s.Conn.Write(b)
	}
	if len(rest) > 0 {
		if _, err := s.Conn.Write(packet([8]byte(b[:8]), rest...)); err != nil {
			return 0, err
		}
	}
	s.mu.Lock()
	s.there = [8]byte(b[:8])
	p := &piece{}
	for _, c := range data {
		tsn := binary.BigEndian.Uint32(c[4:])
		if !s.some {
			s.some, s.taken, s.sentTo, s.upTo, s.top = true, tsn-1, tsn-1, tsn-1, tsn-1
		}
		if tsn != s.taken+1 {
			continue // SCTP sends it again: it is here already
		}
		s.taken = tsn
		if p.chunks == nil {
			p.first, p.chunks = tsn, make([]byte, 0, len(b)-sctpHeader)
		}
		user, _ := isData(c)
		p.last, p.lastChunk, p.user = tsn, len(p.chunks), p.user+user
		p.chunks = append(p.chunks, c...)
		for len(p.chunks)%4 != 0 {
			p.chunks = append(p.chunks, 0)
		}
	}
	if p.chunks != nil {
		s.pieces = append(s.pieces, p)
		s.waits += p.user
	}
	s.mu.Unlock()
	poke(s.owed)
	poke(s.wake)
	return len(b), nil
}

// Read is what SCTP hears: what comes from the far end but its
// acknowledgements, and this one's in their place.
func (s *sending) Read(b []byte) (int, error) {
	select {
	case p, ok := <-s.in:
		if !ok {
			return 0, s.err
		}
		return copy(b, p), nil
	case <-s.owed:
		s.mu.Lock()
		defer s.mu.Unlock()
		c := make([]byte, 16)
		c[0], c[3] = chunkSACK, 16
		binary.BigEndian.PutUint32(c[4:], s.taken)
		binary.BigEndian.PutUint32(c[8:], 1<<30) // room for whatever it has to say
		return copy(b, packet(s.here, c)), nil
	}
}

// hear reads what comes from the far end.
func (s *sending) hear() {
	defer close(s.in)
	b := make([]byte, 8<<10)
	for {
		n, err := s.Conn.Read(b)
		if err != nil {
			s.err = err
			s.once.Do(func() { close(s.closed) })
			return
		}
		if p := s.heard(b[:n]); p != nil {
			select {
			case s.in <- p:
			case <-s.closed:
				s.err = net.ErrClosed
				return
			}
		}
	}
}

// heard takes the acknowledgements out of a packet, and returns what is left of
// it for SCTP, if anything is.
func (s *sending) heard(b []byte) []byte {
	var acks, rest [][]byte
	data := false
	if !chunksOf(b, func(c []byte) {
		if c[0] == chunkSACK {
			acks = append(acks, c)
			return
		}
		_, ok := isData(c)
		data = data || ok
		rest = append(rest, c)
	}) {
		return slices.Clone(b)
	}
	head := [8]byte(b[:8])
	s.mu.Lock()
	if binary.BigEndian.Uint32(head[4:]) != 0 { // an INIT has no tag
		s.here = head
	}
	for _, c := range acks {
		s.acknowledged(s.now(), c)
	}
	// Who sends DATA has taken the cookie, and its word of that was lost. SCTP would let go
	// of all that comes until it sent the cookie again and heard of it, a second later or
	// three or seven: so it hears that now.
	welcome := s.cookie && data
	if welcome || rest != nil && rest[0][0] == chunkCookieAck {
		s.cookie = false
	}
	s.mu.Unlock()
	switch {
	case welcome:
		rest = slices.Insert(rest, 0, []byte{chunkCookieAck, 0, 0, 4})
	case len(acks) == 0:
		return slices.Clone(b)
	case len(rest) == 0:
		return nil
	}
	return packet(head, rest...)
}

// acknowledged takes in a SACK.
func (s *sending) acknowledged(now time.Duration, c []byte) {
	n := int(binary.BigEndian.Uint16(c[2:]))
	if n < 16 || !s.some {
		return
	}
	upTo, gaps := binary.BigEndian.Uint32(c[4:]), int(binary.BigEndian.Uint16(c[12:]))
	if n < 16+4*gaps || before(upTo, s.upTo) || before(s.sentTo, upTo) {
		return // none, one that was overtaken, or one of what never left
	}
	s.upTo = upTo
	top := upTo
	if gaps > 0 {
		top += uint32(binary.BigEndian.Uint16(c[14+4*gaps:]))
	}
	overtaken := before(top, s.top) // by one that says more
	if !overtaken {
		s.top = top
		s.window = int(binary.BigEndian.Uint32(c[8:]))
		s.mostGaps = max(s.mostGaps, gaps)
		s.untold = gaps >= gapsTold && gaps == s.mostGaps
	}

	var soon time.Duration
	most := int64(-1)
	some := false
	arrives := func(p *piece) {
		if p.state == arrived {
			return
		}
		if p.state == underWay {
			s.under -= p.size
		}
		p.state, some = arrived, true
		s.out -= p.user
		s.control.Acked(p.mark, p.size)
		// Of one that left twice it may be the first that arrived: surely so if
		// nothing ever came back that soon.
		number, first := p.number, p.times == 1
		if !first && now-p.at < s.soonest {
			number = p.numberBefore
		}
		if number > most {
			most, soon = number, 0
			if first {
				soon = now - p.at
			}
		}
	}
	gone := 0
	for gone < s.fresh && !before(upTo, s.pieces[gone].last) {
		arrives(s.pieces[gone])
		gone++
	}
	clear(s.pieces[:gone])
	s.pieces, s.fresh = s.pieces[gone:], s.fresh-gone
	i := 0
	for g := range gaps {
		from, to := upTo+uint32(binary.BigEndian.Uint16(c[16+4*g:])), upTo+uint32(binary.BigEndian.Uint16(c[18+4*g:]))
		for ; i < s.fresh && before(s.pieces[i].first, from); i++ {
			if p := s.pieces[i]; p.state == arrived && !overtaken {
				// The far end let go of it for want of room, as it may.
				p.state = lost
				s.out += p.user
				s.goesAgain(p)
			}
		}
		for ; i < s.fresh && !before(to, s.pieces[i].last); i++ {
			arrives(s.pieces[i])
		}
	}
	if most > s.newest {
		s.newest = most
	}
	if soon > 0 {
		s.answered(soon)
	}
	if some {
		s.vain, s.forced = 0, 0
	}
	if s.losses(now) || some {
		s.control.Told(now, soon, s.under)
	}
	poke(s.wake)
}

func (s *sending) answered(soon time.Duration) {
	s.latest = soon
	if s.srtt == 0 {
		s.srtt, s.rttvar, s.soonest = soon, soon/2, soon
		return
	}
	s.soonest = min(s.soonest, soon)
	s.rttvar += ((s.srtt - soon).Abs() - s.rttvar) / 4
	s.srtt += (soon - s.srtt) / 8
}

// goesAgain puts a lost piece among those to be sent again, which go in the order
// of their numbers: the far end reads none that are after one missing.
func (s *sending) goesAgain(p *piece) {
	if p.queued {
		return
	}
	p.queued = true
	i := len(s.again)
	for i > 0 && before(p.first, s.again[i-1].first) {
		i--
	}
	s.again = slices.Insert(s.again, i, p)
}

func (s *sending) loses(p *piece) {
	p.state = lost
	s.under -= p.size
	s.control.Lost(p.mark, p.size)
	s.goesAgain(p)
}

// losses looks for packets that are lost, by those that left after them and
// arrived.
func (s *sending) losses(now time.Duration) (some bool) {
	late := max(s.latest, s.srtt)
	late += max(late/lateBy, time.Millisecond)
	s.lateAt = 0
	n := 0 // of order, those that are kept of the ones looked at
	for i, d := range s.order {
		if d.p.state == underWay && d.p.number == d.number {
			if d.number > s.newest || d.number > s.newest-lostAfter && now-d.p.at < late {
				if d.number <= s.newest {
					s.lateAt = d.p.at + late
				}
				if n == 0 { // as nearly always: the rest stays where it is
					clear(s.order[:i])
					s.order = s.order[i:]
					return some
				}
				n += copy(s.order[n:], s.order[i:])
				break
			}
			if s.untold && before(s.top, d.p.last) {
				s.order[n] = d // it may be there
				n++
				continue
			}
			s.loses(d.p)
			some = true
		}
	}
	clear(s.order[n:])
	s.order = s.order[:n]
	return some
}

// patience is how long the last packets that left are waited for.
func (s *sending) patience() time.Duration {
	d := 300 * time.Millisecond // before anything is known of the line
	if s.srtt > 0 {
		d = s.srtt + max(4*s.rttvar, 10*time.Millisecond) + probeWait
	}
	return min(d<<max(0, min(s.vain, 10)-2), max(probeMost, d))
}

// run has the packets leave, each in its time.
func (s *sending) run() {
	t := time.NewTimer(time.Hour)
	defer t.Stop()
	for {
		// Those that may leave together do so at one moment, as the pace counts.
		now := s.now()
		at, err := s.go_on(now)
		if err != nil {
			s.Close()
			return
		}
		if at == 0 {
			at = now + time.Hour
		}
		t.Reset(at - s.now())
		select {
		case <-s.wake:
		case <-t.C:
		case <-s.closed:
			return
		}
	}
}

// go_on sends what may leave now, and returns when to look again; 0, not before
// something comes.
func (s *sending) go_on(now time.Duration) (time.Duration, error) {
	for {
		s.mu.Lock()
		b, at := s.next(now)
		if s.soon != nil && s.waits <= s.ahead() {
			close(s.soon)
			s.soon = nil
		}
		s.mu.Unlock()
		if b == nil {
			return at, nil
		}
		if _, err := s.Conn.Write(b); err != nil {
			return 0, err
		}
	}
}

// next is the packet that leaves now, or else when to look again; 0, not before
// something comes.
func (s *sending) next(now time.Duration) (b []byte, at time.Duration) {
	if s.lateAt > 0 && now >= s.lateAt && s.losses(now) {
		s.control.Told(now, 0, s.under)
	}
	if s.under > 0 {
		if at = s.lastAt + s.patience(); now >= at {
			// Nothing was heard of the last that left. What the far end waits for
			// first goes once more, and what it then says tells of the rest.
			s.vain++
			s.forced = probes
			for i, n := 0, 0; i < s.fresh && n < probes; i++ {
				if p := s.pieces[i]; p.state == underWay {
					s.loses(p)
					n++
				}
			}
			s.control.Told(now, 0, s.under)
			s.lastAt = now
			at = now + s.patience()
		}
		if s.lateAt > 0 {
			at = min(at, s.lateAt)
		}
	}
	for len(s.again) > 0 && s.again[0].state != lost {
		s.again[0].queued = false
		s.again[0] = nil
		s.again = s.again[1:]
	}
	if s.forced > 0 && len(s.again) > 0 {
		s.forced--
		return s.leaves(now, s.takeAgain()), 0
	}
	if s.under >= s.control.Window() {
		return nil, at
	}
	if !s.control.MaySend(now) {
		if pace := s.control.NextSend(); at == 0 || pace < at {
			at = max(pace, now+time.Microsecond)
		}
		return nil, at
	}
	if len(s.again) > 0 {
		return s.leaves(now, s.takeAgain()), 0
	}
	if s.fresh < len(s.pieces) {
		if p := s.pieces[s.fresh]; s.out == 0 || s.out+p.user <= s.window {
			s.bundle(p)
			s.fresh++
			s.waits -= p.user
			s.out += p.user
			s.sentTo = p.last
			return s.leaves(now, p), 0
		}
	}
	s.control.NothingToSend(now)
	return nil, at
}

func (s *sending) takeAgain() *piece {
	p := s.again[0]
	s.again[0] = nil
	s.again = s.again[1:]
	p.queued = false
	return p
}

// bundle puts those that wait behind p into its packet, as far as they fit.
func (s *sending) bundle(p *piece) {
	n := 0
	for _, q := range s.pieces[s.fresh+1:] {
		if len(p.chunks)+len(q.chunks) > mtu-sctpHeader {
			break
		}
		p.lastChunk = len(p.chunks) + q.lastChunk
		p.chunks = append(p.chunks, q.chunks...)
		p.last, p.user = q.last, p.user+q.user
		n++
	}
	s.pieces = slices.Delete(s.pieces, s.fresh+1, s.fresh+1+n)
}

// leaves has p be sent now, and returns its packet.
func (s *sending) leaves(now time.Duration, p *piece) []byte {
	s.number++
	p.numberBefore, p.number = p.number, s.number
	p.times++
	p.size = sctpHeader + len(p.chunks) + overDTLS
	p.mark = s.control.Sent(now, p.size, s.under)
	p.at, p.state = now, underWay
	s.lastAt = now
	s.under += p.size
	s.order = append(s.order, departure{p, s.number})
	// The far end acknowledges every other packet, or a while later. One that it missed
	// it is to acknowledge at once, and so the last for now: nothing else waits to leave,
	// nor anybody to write more.
	if p.times > 1 || s.fresh == len(s.pieces) && len(s.again) == 0 && s.soon == nil {
		p.chunks[p.lastChunk+1] |= flagNow
	}
	return packet(s.there, p.chunks)
}

// ahead is how many users' bytes may wait to leave for more to be taken on. Under mu.
func (s *sending) ahead() int { return max(payload, int(s.control.Rate()*aheadTime.Seconds())) }

// room is how much may be written at once, with queued bytes still in SCTP: nothing
// while enough waits to leave, and soon is closed then once that may be otherwise.
func (s *sending) room(queued int) (message int, soon <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.waits+queued > s.ahead() {
		if s.soon == nil {
			s.soon = make(chan struct{})
		}
		return 0, s.soon
	}
	n := int(s.control.Rate()*messageTime.Seconds()) / (mtu + overDTLS)
	return min(max(n, 1), messageMost) * payload, nil
}
