// SPDX-License-Identifier: AGPL-3.0-or-later

package bbr

import (
	"container/heap"
	"math/rand/v2"
	"slices"
	"time"

	quic "github.com/iprodev/novracore/internal/quicgo"
)

// A line between two ends, in a time of its own: what a test over it takes is
// what the counting takes, not what the packets would. One end sends as quic-go
// does, by a Control: what it takes for lost, and when, is as there.
type line struct {
	rate   float64                                   // bytes a second
	soon   time.Duration                             // both ways, with nothing queued
	queue  float64                                   // bytes that wait at the narrowest place at the most
	loss   float64                                   // share of the packets that are lost of themselves
	bunch  time.Duration                             // acknowledgements come every so often
	wants  func(now time.Duration) bool              // whether there is something to send; nil: always
	pieces int                                       // bytes the application writes at once; 0: there is always more
	gap    time.Duration                             // between two pieces
	at     map[time.Duration]func(*line)             // what changes, and when
	stands [2]time.Duration                          // every so often, for so long, nothing gets through
	leak   func(now time.Duration, inFlight int) int // what quic-go takes away without telling
	credit int                                       // bytes that may be ahead of what the far end took, in order; 0: any

	rng *rand.Rand
	now time.Duration
	ev  events
	seq int

	c        *Control
	nextPN   int
	out      map[int]*flying // under way, as the sender knows it
	order    []int           // their numbers, in the order they left
	inFlight int
	again    []int // pieces of the stream lost, first to be sent again
	stream   int   // the next new one
	first    map[int]time.Duration
	largest  int
	srtt     time.Duration
	latest   time.Duration
	timer    time.Duration // of the loss
	wake     time.Duration
	piece    int
	waits    time.Duration
	asks     bool

	took     int           // of the stream, in order, by the far end, as the sender knows
	free     time.Duration // when the narrowest place is done with what it has
	got      map[int]bool  // of the stream
	inOrder  int
	unacked  []int
	ackTimer bool

	// What came of it.
	came     int
	dropped  int
	sent     int
	delays   []time.Duration
	seconds  []int // bytes that came in each second
	modes    map[mode]time.Duration
	modeAt   time.Duration
	queued   []float64 // how long the queue was as each packet came to the narrowest place, in seconds
	queuedAt []time.Duration
}

type flying struct {
	mark   quic.PacketMark
	size   int
	stream int
}

type event struct {
	at  time.Duration
	seq int
	do  func()
}
type events []event

func (e events) Len() int { return len(e) }
func (e events) Less(i, j int) bool {
	return e[i].at < e[j].at || e[i].at == e[j].at && e[i].seq < e[j].seq
}
func (e events) Swap(i, j int) { e[i], e[j] = e[j], e[i] }
func (e *events) Push(x any)   { *e = append(*e, x.(event)) }
func (e *events) Pop() any {
	old := *e
	x := old[len(old)-1]
	*e = old[:len(old)-1]
	return x
}

func (l *line) after(d time.Duration, do func()) {
	l.seq++
	heap.Push(&l.ev, event{l.now + d, l.seq, do})
}

const full = 1252

// run has the line carry for so long.
func (l *line) run(long time.Duration) *line {
	l.rng = rand.New(rand.NewPCG(1, uint64(l.rate)+uint64(l.loss*1e4)+uint64(l.soon)))
	if l.c == nil {
		l.c = newControl()
	}
	l.out, l.first, l.got = map[int]*flying{}, map[int]time.Duration{}, map[int]bool{}
	l.modes = map[mode]time.Duration{}
	l.largest = -1
	l.now = time.Hour // as quic-go's clock
	began := l.now
	l.modeAt = l.now
	l.piece = l.pieces
	for at, do := range l.at {
		l.after(at, func() { do(l) })
	}
	l.after(0, l.send)
	for len(l.ev) > 0 && l.ev[0].at < began+long {
		e := heap.Pop(&l.ev).(event)
		l.now = e.at
		m := l.c.mode
		e.do()
		if l.c.mode != m {
			l.modes[m] += l.now - l.modeAt
			l.modeAt = l.now
		}
	}
	l.modes[l.c.mode] += began + long - l.modeAt
	return l
}

func (l *line) has() bool {
	if len(l.again) > 0 {
		return true
	}
	if l.wants != nil && !l.wants(l.now-time.Hour) {
		return false
	}
	if l.credit > 0 && (l.stream-l.took)*full >= l.credit {
		return false
	}
	if l.pieces > 0 && l.piece <= 0 {
		if l.waits == 0 {
			l.waits = l.now + l.gap
			l.after(l.gap, l.send)
			return false
		}
		if l.now < l.waits {
			return false
		}
		l.piece, l.waits = l.pieces, 0
	}
	return true
}

func (l *line) send() {
	for {
		if l.inFlight >= l.c.Window() {
			return
		}
		if !l.c.MaySend(l.now) {
			at := l.c.NextSend()
			if at <= l.now {
				at = l.now + time.Microsecond
			}
			if l.wake <= l.now || at < l.wake {
				l.wake = at
				// A timer comes a little late.
				l.after(at-l.now+time.Duration(l.rng.IntN(80))*time.Microsecond, func() { l.wake = 0; l.send() })
			}
			return
		}
		if !l.has() {
			l.c.NothingToSend(l.now)
			if l.wants != nil && !l.asks {
				l.asks = true
				l.after(time.Millisecond, func() { l.asks = false; l.send() })
			}
			return
		}
		var s int
		if len(l.again) > 0 {
			s, l.again = l.again[0], l.again[1:]
		} else {
			s = l.stream
			l.stream++
			l.piece -= full
			l.first[s] = l.now
		}
		pn := l.nextPN
		l.nextPN++
		l.out[pn] = &flying{l.c.Sent(l.now, full, l.inFlight), full, s}
		l.order = append(l.order, pn)
		l.inFlight += full
		l.sent++
		l.travel(pn, s)
	}
}

func (l *line) stood(at time.Duration) (until time.Duration) {
	if l.stands[0] == 0 {
		return at
	}
	in := (at - time.Hour) % l.stands[0]
	if at-time.Hour > l.stands[0] && in < l.stands[1] {
		return at + l.stands[1] - in
	}
	return at
}

func (l *line) travel(pn, s int) {
	waits := max(0, l.free-l.now)
	l.queued, l.queuedAt = append(l.queued, waits.Seconds()), append(l.queuedAt, l.now)
	if waits.Seconds()*l.rate > l.queue {
		l.dropped++
		return
	}
	l.free = l.stood(max(l.now, l.free)) + time.Duration(full/l.rate*float64(time.Second))
	if l.rng.Float64() < l.loss {
		l.dropped++
		return
	}
	l.after(l.free-l.now+l.soon/2, func() { l.arrive(pn, s) })
}

func (l *line) arrive(pn, s int) {
	if !l.got[s] {
		l.got[s] = true
		l.came += full
		at := int((l.now - time.Hour) / time.Second)
		for len(l.seconds) <= at {
			l.seconds = append(l.seconds, 0)
		}
		l.seconds[at] += full
		for l.got[l.inOrder] {
			l.delays = append(l.delays, l.now-l.first[l.inOrder])
			l.inOrder++
		}
	}
	l.unacked = append(l.unacked, pn)
	if l.bunch > 0 {
		if !l.ackTimer {
			l.ackTimer = true
			l.after(l.bunch-l.now%l.bunch, l.ack)
		}
		return
	}
	if len(l.unacked) >= 2 {
		l.ack()
	} else if !l.ackTimer {
		l.ackTimer = true
		l.after(25*time.Millisecond, l.ack)
	}
}

func (l *line) ack() {
	l.ackTimer = false
	if len(l.unacked) == 0 {
		return
	}
	pns, took := l.unacked, l.inOrder
	l.unacked = nil
	l.after(l.soon/2, func() { l.took = max(l.took, took); l.acked(pns) })
}

func (l *line) acked(pns []int) {
	slices.Sort(pns)
	var rtt time.Duration
	last := pns[len(pns)-1]
	if f := l.out[last]; f != nil && last > l.largest {
		rtt = l.now - f.mark.SentAt
		l.latest = rtt
		if l.srtt == 0 {
			l.srtt = rtt
		}
		l.srtt += (rtt - l.srtt) / 8
	}
	l.largest = max(l.largest, last)
	some := false
	for _, pn := range pns {
		if f := l.out[pn]; f != nil {
			l.c.Acked(f.mark, f.size)
			l.inFlight -= f.size
			delete(l.out, pn)
			some = true
		}
	}
	l.losses()
	if some {
		l.told(rtt)
	}
	l.send()
}

func (l *line) told(rtt time.Duration) {
	if l.leak != nil {
		l.inFlight = l.leak(l.now-time.Hour, l.inFlight)
	}
	l.c.Told(l.now, rtt, l.inFlight)
}

func (l *line) losses() (lost bool) {
	late := max(l.latest, l.srtt) * 9 / 8
	keep := l.order[:0]
	l.timer = 0
	for i, pn := range l.order {
		f := l.out[pn]
		if f == nil {
			continue
		}
		if pn > l.largest {
			keep = append(keep, l.order[i:]...)
			break
		}
		if pn <= l.largest-3 || l.now-f.mark.SentAt >= late {
			l.c.Lost(f.mark, f.size)
			l.inFlight -= f.size
			delete(l.out, pn)
			if !l.got[f.stream] {
				l.again = append(l.again, f.stream)
			}
			lost = true
			continue
		}
		if l.timer == 0 {
			l.timer = f.mark.SentAt + late
			at := l.timer
			l.after(at-l.now, func() {
				if l.timer == at && l.losses() {
					l.told(0)
					l.send()
				}
			})
		}
		keep = append(keep, pn)
	}
	l.order = keep
	slices.Sort(l.again)
	return lost
}

// speed is what came in a second between two times, as a share of the line.
func (l *line) speed(from, to int) float64 {
	n := 0
	for i := from; i < to && i < len(l.seconds); i++ {
		n += l.seconds[i]
	}
	return float64(n) / float64(to-from) / l.rate
}

func (l *line) delay(share float64) time.Duration {
	d := slices.Clone(l.delays)
	slices.Sort(d)
	if len(d) == 0 {
		return 0
	}
	return d[min(len(d)-1, int(share*float64(len(d))))].Round(time.Millisecond)
}

// waited is how long what came to the narrowest place between two times waited there, in the
// middle.
func (l *line) waited(from, to time.Duration) time.Duration {
	var w []float64
	for i, at := range l.queuedAt {
		if at -= time.Hour; at >= from && at < to {
			w = append(w, l.queued[i])
		}
	}
	slices.Sort(w)
	if len(w) == 0 {
		return 0
	}
	return time.Duration(w[len(w)/2] * float64(time.Second)).Round(time.Millisecond)
}
