// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"errors"
	"math"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/iprodev/novracore/internal/deadline"
	"github.com/iprodev/novracore/internal/transport"
)

// Room for a session's streams on a slow way.
//
// What a session carries goes in the order it was written, and each stream
// may have a mebibyte on its way before its far end reads it. A way over
// DNS carries some tens of kilobytes a second at best: a download put that
// mebibyte ahead of everything else, and whatever came after it, the answer
// to a new connection, a voice message's, waited half a minute to several
// for its turn. So does an upload, or a download, over any way of a line that
// carries little. So while such a way carries the session, what the streams
// have to say waits in them, not in the session: they are let write a little at
// a time, in turn, as the way takes what was written. A turn goes to the stream
// that was let write least: so one that is new, or writes little, a name's answer,
// a connection's beginning, a message, goes before those that write on and on.
//
// Over DNS, where one answer may take seconds and a page a minute, the turn is that of the stream with
// the least to say, all that waits behind what it writes counted (transport.Backed): each thing that
// is small is over soon, and not all of them late. Of one that cannot tell, an application's
// datagrams, what it said lately is what it is taken to have left. Of those with much to say one
// goes on until it is done, and then the next: two that go by turns are both done when the last
// would be, and what gives up on an answer after some seconds, as a messenger does, would give up
// on both, and ask for both again.

const (
	// dnsAhead is how much may wait in the session for a way over DNS that does not say how
	// much goes on it in a moment (way.inAMoment); a turn on it is half of that, between dnsTurnLeast
	// and dnsTurn.
	dnsAhead     = 16 << 10
	dnsTurn      = 4 << 10
	dnsTurnLeast = 512
	// A stream with muchLeft to say, or more than is known, is one of those that go one after
	// another; and who has written a muchGone goes behind the others of them.
	muchLeft = 48 << 10
	muchGone = 256 << 10
	// readAtOnce is so much to write at once that more waits behind it, where nobody can say.
	readAtOnce = 24 << 10
	// A stream that wrote nothing for anewAfter begins anew; and what it said lately (had.lately)
	// is forgotten by and by, over latelyFor: a call goes before a download over QUIC.
	anewAfter = time.Second
	latelyFor = 4 * time.Second
	// leftFor is for how long what an application had to say goes on after it closed its
	// connection, where that is of no use to it any more (transport.EndsWhole).
	leftFor = time.Second
	// For any other way that has less under way than it might (roomOn), a
	// session has a part of that ahead, no less than turnLeast and no more than
	// aheadMost, and that is a turn, which is no more than turnMost.
	turnPart  = 16
	turnLeast = 2 << 10
	turnMost  = 32 << 10
	aheadMost = 256 << 10
	// Where there is no way it has aheadLeast, and a turn is of slowTurn.
	aheadLeast = 4 << 10
	slowTurn   = 8 << 10
	// turnLead is how much a stream that is new, or wrote little, may write before
	// the others go on.
	turnLead = 16 << 10
	// quietFor is how long a stream had nothing to write to count as a new one when it
	// has again: an answer in a chat goes before the first of a page's many streams too,
	// however much was said there before.
	quietFor = 100 * time.Millisecond
	// turnFor is for how long room is kept for a stream that was let
	// write: one whose far end reads no more does not write then either,
	// and must not keep the others from it.
	turnFor = 50 * time.Millisecond
)

// turn is a stream waiting to write n bytes, or let write them.
type turn struct {
	n int
	// from is how much the stream was let write before, and no less than what each of
	// those was that write on and on, but for turnLead (durable.turns): the least goes
	// first.
	from  uint64
	left  int // what it has to say in all, over DNS, as far as is known
	of    *had
	ok    chan struct{} // closed once it may
	kept  bool          // room is kept for it
	timer *time.Timer
}

// had is how much a stream was let write (turn.from), and when it last wrote; and, over DNS,
// since when it has had something to say all the time, how much it wrote since, and how much
// lately. Under the durable's mu.
type had struct {
	n      uint64
	at     time.Time
	since  time.Time
	wrote  int
	lately float64
}

// saidLately is how much a stream wrote lately, by now.
func (h *had) saidLately(now time.Time) float64 {
	return h.lately * math.Exp(-now.Sub(h.at).Seconds()/latelyFor.Seconds())
}

// ahead is how much may wait in the session for a way, and the most a stream
// writes at a turn; ok false for any amount. Under mu.
func (d *durable) ahead() (n, turn int, ok bool) {
	p := d.primary
	switch {
	case d.closed:
		return 0, 0, false
	case p != nil && p.last:
		n, turn = p.ahead()
		return n, turn, true
	case d.cfg.queued <= 0:
		return 0, 0, false
	case p == nil:
		return aheadLeast, slowTurn, true
	}
	room := d.roomOn(p, time.Now())
	if room >= d.cfg.wayWindow {
		return 0, 0, false
	}
	n = min(max(room/turnPart, turnLeast), aheadMost)
	return n, min(n, turnMost), true
}

// ahead is how much may wait for a way over DNS, and what a turn is on it.
func (w *way) ahead() (n, turn int) {
	n = dnsAhead
	if w.inAMoment != nil {
		n = w.inAMoment()
	}
	return n, min(max(n/2, dnsTurnLeast), dnsTurn)
}

// overDNS reports whether a way over DNS carries the session.
func (d *durable) overDNS() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.primary != nil && d.primary.last
}

// waiting is how many bytes wait in the session for a way, and are to: what
// was written and not yet sent, what is to be sent again, and what streams
// were let write. Under mu.
func (d *durable) waiting() int {
	n := int(d.written-d.next) + d.letting
	for _, s := range d.resend {
		n += int(s.to - s.from)
	}
	return n
}

// letOn lets the streams that wait write, each in its turn, while there is
// room, or once the way that carries the session is no slow one. Under mu.
func (d *durable) letOn() {
	if len(d.queue) == 0 {
		return
	}
	n, _, slow := d.ahead()
	for len(d.queue) > 0 && (!slow || d.waiting() < n) {
		next := d.nextTurn()
		t := d.queue[next]
		if d.queue = slices.Delete(d.queue, next, next+1); len(d.queue) == 0 {
			d.queue = nil
		}
		d.turns = max(d.turns, t.from)
		d.letting += t.n
		t.kept = true
		t.timer = time.AfterFunc(turnFor, func() { d.wrote(t) })
		close(t.ok)
	}
}

// nextTurn is whose turn it is, of those that wait: the one that has least to say, over DNS, or
// the one that was let write least. Under mu.
func (d *durable) nextTurn() int {
	next := 0
	overDNS := d.primary != nil && d.primary.last
	for i, t := range d.queue {
		if overDNS && t.before(d.queue[next]) || !overDNS && t.from < d.queue[next].from {
			next = i
		}
	}
	return next
}

// before reports whether t goes before o over DNS.
func (t *turn) before(o *turn) bool {
	a, b := t.left >= muchLeft, o.left >= muchLeft
	if a && b {
		return t.of.since.Before(o.of.since)
	}
	return b || !a && t.left < o.left
}

// stands is where a stream that was let write h stands among the others (turn.from), as a new
// one does where it had nothing to write for a while. Under mu.
func (d *durable) stands(h *had, now time.Time) uint64 {
	n := d.turns - min(d.turns, turnLead)
	if now.Sub(h.at) < quietFor {
		n = max(n, h.n)
	}
	return n
}

// wrote gives up the room kept for t: it wrote, or did not in its time.
func (d *durable) wrote(t *turn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := time.Now()
	t.of.lately, t.of.at = t.of.saidLately(now)+float64(t.n), now
	if t.of.wrote += t.n; t.of.wrote >= muchGone {
		t.of.since, t.of.wrote = t.of.at, 0
	}
	if t.kept {
		t.kept = false
		t.timer.Stop()
		d.letting -= t.n
		d.letOn()
	}
}

// await waits until a stream that was let write h before may write p, or the
// first bytes of it, and returns how many, and its turn, given back with wrote
// once they are written; nil where it need not wait for one. Behind is how much
// more it has to say after p, or less than 0 where it cannot tell. It gives up when over says so, or gone is closed; and
// returns 0 once look says so, for its stream to see whether it still has all that to say.
func (d *durable) await(p, behind int, h *had, over, gone <-chan struct{}, look <-chan time.Time) (n int, t *turn, err error) {
	d.mu.Lock()
	_, most, slow := d.ahead()
	if !slow {
		d.mu.Unlock()
		return p, nil, nil
	}
	now := time.Now()
	if behind < 0 {
		behind = int(h.saidLately(now))
	}
	t = &turn{n: min(p, most), left: p + behind, of: h, ok: make(chan struct{})}
	if h.since.IsZero() || now.Sub(h.at) > anewAfter {
		h.since, h.wrote = now, 0
	}
	t.from = d.stands(h, now)
	h.n = t.from + uint64(t.n)
	d.queue = append(d.queue, t)
	d.letOn()
	d.mu.Unlock()
	select {
	case <-t.ok:
		return t.n, t, nil
	default:
	}
	select {
	case <-t.ok:
		return t.n, t, nil
	case <-over:
		err = os.ErrDeadlineExceeded
	case <-gone:
		err = net.ErrClosed
	case <-look:
	}
	d.mu.Lock()
	i := slices.Index(d.queue, t)
	if i >= 0 {
		d.queue = slices.Delete(d.queue, i, i+1)
		h.n = t.from
	}
	d.mu.Unlock()
	if i < 0 {
		d.wrote(t) // its turn came as it gave up
	}
	return 0, nil, err
}

// roomy is a stream of a session that writes when the session has room for
// it.
type roomy struct {
	net.Conn
	d    *durable
	had  had
	over *deadline.Deadline // for writing
	gone chan struct{}
	once sync.Once

	behind atomic.Pointer[backing]
}

// backing is what waits to be written to a stream behind what it is given (transport.Backed).
type backing struct {
	waits   transport.Behind
	dropped bool
}

// errUnsaid is that an application closed its connection before all that it said there had gone.
var errUnsaid = errors.New("session: the application is gone, and what it had left to say with it")

// BackedBy implements transport.Backed.
func (r *roomy) BackedBy(behind transport.Behind, dropped bool) {
	r.behind.Store(&backing{behind, dropped})
}

func newRoomy(s net.Conn, d *durable) *roomy {
	return &roomy{Conn: s, d: d, over: deadline.New(), gone: make(chan struct{})}
}

func (r *roomy) Write(p []byte) (int, error) {
	written := 0
	var closed time.Time // when the application was seen to have closed its connection
	for {
		behind, look := -1, (<-chan time.Time)(nil)
		if b := r.behind.Load(); b != nil && r.d.overDNS() {
			n, over := b.waits()
			if behind = n; n <= 0 && !over && len(p) >= readAtOnce {
				behind = muchLeft
			}
			switch {
			case !b.dropped:
			case over && closed.IsZero():
				closed = time.Now()
				fallthrough
			case !over || time.Since(closed) < leftFor:
				look = time.After(leftFor / 2)
			default:
				return written, errUnsaid
			}
		}
		n, t, err := r.d.await(len(p)-written, behind, &r.had, r.over.Done(), r.gone, look)
		if err != nil {
			return written, err
		}
		if n == 0 {
			continue
		}
		m, err := r.Conn.Write(p[written : written+n])
		if t != nil {
			r.d.wrote(t)
		}
		if written += m; err != nil || written == len(p) {
			return written, err
		}
	}
}

func (r *roomy) Close() error {
	r.once.Do(func() { close(r.gone) })
	return r.Conn.Close()
}

func (r *roomy) SetDeadline(t time.Time) error {
	r.over.Set(t)
	return r.Conn.SetDeadline(t)
}

func (r *roomy) SetWriteDeadline(t time.Time) error {
	r.over.Set(t)
	return r.Conn.SetWriteDeadline(t)
}
