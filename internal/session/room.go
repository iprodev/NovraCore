// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/iprodev/novracore/internal/deadline"
)

// Room for a session's streams on a slow way.
//
// What a session carries goes in the order it was written, and each stream
// may have a mebibyte on its way before its far end reads it. A way over
// DNS carries some tens of kilobytes a second at best: a download put that
// mebibyte ahead of everything else, and whatever came after it, the answer
// to a new connection, a voice message's, waited half a minute to several
// for its turn. So does an upload over any way of a line that carries little
// up. So while such a way carries the session, what the streams have to say
// waits in them, not in the session: they are let write a little at a time,
// in turn, as the way takes what was written.

const (
	// dnsAhead is how much may wait in the session for a way over DNS:
	// what that way takes at once, so that it never waits for more.
	dnsAhead = 16 << 10
	// dnsTurn is the most a stream writes before the next has its turn.
	dnsTurn = 4 << 10
	// For any other way that has less under way than it might (roomOn), as
	// for none, a session has a part of that ahead, no less than aheadLeast;
	// and a turn is of slowTurn, or as over DNS where that is a good part of
	// what is ahead.
	aheadPart  = 8
	aheadLeast = 4 << 10
	slowTurn   = 8 << 10
	// turnFor is for how long room is kept for a stream that was let
	// write: one whose far end reads no more does not write then either,
	// and must not keep the others from it.
	turnFor = 50 * time.Millisecond
)

var simTurn, simPart = int(simF("NOVRA_SIMTURN", 2048)), simF("NOVRA_SIMPART", 16)

var lead = uint64(simF("NOVRA_SIMLEAD", 16)) << 10

// turn is a stream waiting to write n bytes, or let write them.
type turn struct {
	n     int
	from  uint64        // where it stands among the others (durable.turns)
	ok    chan struct{} // closed once it may
	kept  bool          // room is kept for it
	timer *time.Timer
}

// ahead is how much may wait in the session for a way, and the most a stream
// writes at a turn; ok false for any amount. Under mu.
func (d *durable) ahead() (n, turn int, ok bool) {
	p := d.primary
	switch {
	case d.closed:
		return 0, 0, false
	case p != nil && p.last:
		return dnsAhead, dnsTurn, true
	case p != nil && p.short:
		return shortAhead, slowTurn, true
	case d.cfg.queued <= 0:
		return 0, 0, false
	case p == nil:
		return aheadLeast, slowTurn, true
	}
	room := d.roomOn(p, time.Now())
	if room >= d.cfg.wayWindow {
		return 0, 0, false
	}
	if t := simTurn; t > 0 {
		n = min(max(room/int(simPart), t), 32<<10)
		return n, n, true
	}
	n = max(room/aheadPart, aheadLeast)
	return n, min(max(n/2, dnsTurn), slowTurn), true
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

// letOn lets the streams that wait write, in the order they came, while
// there is room, or once the way that carries the session is no slow one.
// Under mu.
func (d *durable) letOn() {
	if len(d.queue) == 0 {
		return
	}
	n, _, slow := d.ahead()
	inOrder := d.primary != nil && (d.primary.last || d.primary.short)
	for len(d.queue) > 0 && (!slow || d.waiting() < n) {
		next := 0
		if !inOrder {
			for i, t := range d.queue {
				if t.from < d.queue[next].from {
					next = i
				}
			}
		}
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

// wrote gives up the room kept for t: it wrote, or did not in its time.
func (d *durable) wrote(t *turn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if t.kept {
		t.kept = false
		t.timer.Stop()
		d.letting -= t.n
		d.letOn()
	}
}

// await waits until a stream may write p, or the first bytes of it, and
// returns how many, and its turn, given back with wrote once they are
// written; nil where it need not wait for one. It gives up when over says
// so, or gone is closed.
func (d *durable) await(p int, had *uint64, over, gone <-chan struct{}) (n int, t *turn, err error) {
	d.mu.Lock()
	_, most, slow := d.ahead()
	if !slow {
		d.mu.Unlock()
		return p, nil, nil
	}
	t = &turn{n: min(p, most), ok: make(chan struct{})}
	t.from = max(*had, d.turns-min(d.turns, lead))
	*had = t.from + uint64(t.n)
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
	}
	d.mu.Lock()
	i := slices.Index(d.queue, t)
	if i >= 0 {
		d.queue = slices.Delete(d.queue, i, i+1)
		*had = t.from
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
	had  uint64
	over *deadline.Deadline // for writing
	gone chan struct{}
	once sync.Once
}

func newRoomy(s net.Conn, d *durable) *roomy {
	return &roomy{Conn: s, d: d, over: deadline.New(), gone: make(chan struct{})}
}

func (r *roomy) Write(p []byte) (int, error) {
	written := 0
	for {
		n, t, err := r.d.await(len(p)-written, &r.had, r.over.Done(), r.gone)
		if err != nil {
			return written, err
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
