// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowLine is a line that carries so many bytes a second from the first end of
// a session to the second, and as much as it is given the other way, whatever
// goes over it taking delay.
type slowLine struct {
	up    float64
	delay time.Duration
	short bool // its ways are of short connections
	mu    sync.Mutex
	free  time.Time // when the line has sent what it was given
}

// lineWay is a way over a slow line: what is given to it waits in a buffer, as
// the system's, until the line takes it; and nothing is, or comes, once it is
// cut, which neither end is told.
type lineWay struct {
	l          *slowLine
	cut        atomic.Bool
	a, b       net.Conn
	wayA, wayB *way
}

// lineBuffer is what a way over a slow line holds of what it was given.
const lineBuffer = 512 << 10

func (l *slowLine) way(t *testing.T, a, b *durable, instead bool, onChoke func(*way)) *lineWay {
	t.Helper()
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	w := &lineWay{l: l, a: a1, b: b1}
	go w.pass(a2, b2, true)
	go w.pass(b2, a2, false)
	ra, rb := a.hasReceived(), b.hasReceived()
	var err error
	if w.wayA, err = a.attachWay(a1, rb, wayOptions{instead: instead, onChoke: onChoke, short: l.short}); err != nil {
		t.Fatal(err)
	}
	if w.wayB, err = b.attachWay(b1, ra, wayOptions{instead: instead, short: l.short}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *lineWay) pass(from, to net.Conn, up bool) {
	type piece struct {
		b  []byte
		at time.Time
	}
	const size = 1400
	given, going := make(chan []byte, lineBuffer/size), make(chan piece, 1<<12)
	go func() {
		defer close(given)
		for {
			b := make([]byte, size)
			n, err := from.Read(b)
			if err != nil {
				return
			}
			given <- b[:n]
		}
	}()
	go func() {
		defer close(going)
		for b := range given {
			at := time.Now()
			if up {
				w.l.mu.Lock()
				if w.l.free.Before(at) {
					w.l.free = at
				}
				w.l.free = w.l.free.Add(time.Duration(float64(len(b)) / w.l.up * 1e9))
				at = w.l.free
				w.l.mu.Unlock()
				time.Sleep(time.Until(at))
			}
			going <- piece{b, at.Add(w.l.delay)}
		}
	}()
	for p := range going {
		time.Sleep(time.Until(p.at))
		if w.cut.Load() {
			continue
		}
		if _, err := to.Write(p.b); err != nil {
			from.Close()
			for range going {
			}
			return
		}
	}
	if !w.cut.Load() {
		to.Close()
	}
}

// slowBench is a session over a slow line, an upload going on in it, and a
// message sent every half second beside, which is echoed.
type slowBench struct {
	line *slowLine
	a, b *durable
	got  atomic.Int64 // of the upload, at the far end
	mu   sync.Mutex
	sent []time.Time     // when each message was
	took []time.Duration // how long each of those answered took, in their order
	last time.Time       // when a message was last answered
}

func newSlowBench(t *testing.T, up float64, delay time.Duration) (b *slowBench, begin func()) {
	b = &slowBench{line: &slowLine{up: up, delay: delay}, a: newDurable(clientDurable, testLogger("client")), b: newDurable(serverDurable, testLogger("server"))}
	open := streamsOver(t, b.a, b.b, func(s net.Conn) {
		kind := make([]byte, 1)
		if _, err := io.ReadFull(s, kind); err != nil {
			return
		}
		buf := make([]byte, 32<<10)
		for {
			n, err := s.Read(buf)
			if kind[0] == 'u' {
				b.got.Add(int64(n))
			} else if n > 0 {
				s.Write(buf[:n])
			}
			if err != nil {
				return
			}
		}
	})
	return b, func() {
		up, chat := open(), open()
		go func() {
			up.Write([]byte("u"))
			for chunk := make([]byte, 32<<10); ; {
				if _, err := up.Write(chunk); err != nil {
					return
				}
			}
		}()
		go func() {
			for {
				var m [8]byte
				if _, err := io.ReadFull(chat, m[:]); err != nil {
					return
				}
				now := time.Now()
				b.mu.Lock()
				b.took, b.last = append(b.took, now.Sub(time.Unix(0, int64(binary.BigEndian.Uint64(m[:]))))), now
				b.mu.Unlock()
			}
		}()
		go func() {
			chat.Write([]byte("m"))
			for {
				var m [8]byte
				now := time.Now()
				b.mu.Lock()
				b.sent = append(b.sent, now)
				b.mu.Unlock()
				binary.BigEndian.PutUint64(m[:], uint64(now.UnixNano()))
				if _, err := chat.Write(m[:]); err != nil {
					return
				}
				time.Sleep(500 * time.Millisecond)
			}
		}()
	}
}

// goesOn sees for d that the upload comes through, and returns the longest it
// did not.
func (b *slowBench) goesOn(d time.Duration) (longest time.Duration) {
	last, at := b.got.Load(), time.Now()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if n := b.got.Load(); n != last {
			last, at = n, time.Now()
		}
		longest = max(longest, time.Since(at))
	}
	return longest
}

// An upload over a line that takes 90 KiB a second fills it, and neither the
// messages beside it wait long nor is its way taken for one the network
// stopped: about a second of the line is under way at a time, whatever the way
// below would take. So it is on a way of short connections.
func TestAnUploadLeavesRoomOnASlowLine(t *testing.T) {
	for name, short := range map[string]bool{"one connection": false, "short connections": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			leavesRoom(t, short)
		})
	}
}

func leavesRoom(t *testing.T, short bool) {
	const up = 90 << 10
	b, begin := newSlowBench(t, up, 70*time.Millisecond)
	b.line.short = short
	var choked atomic.Int32
	b.line.way(t, b.a, b.b, false, func(*way) { choked.Add(1) })
	time.Sleep(300 * time.Millisecond)
	begin()
	began := time.Now()
	time.Sleep(20 * time.Second)
	if n := choked.Load(); n > 0 {
		t.Errorf("the way was taken for stopped, %d times", n)
	}
	if share := float64(b.got.Load()) / up / time.Since(began).Seconds(); share < 0.85 {
		t.Errorf("the upload took %.0f %% of the line", 100*share)
	} else {
		t.Logf("the upload took %.0f %% of the line", 100*share)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	late, all := 0, 0
	for i, at := range b.sent {
		switch {
		case i < len(b.took) && b.took[i] <= 3*time.Second:
		case i >= len(b.took) && time.Since(at) <= 3*time.Second:
			continue // it may yet
		default:
			late++
		}
		all++
	}
	slices.Sort(b.took)
	if all == 0 || late > all/20 {
		t.Errorf("%d of %d messages were not answered within 3 s", late, all)
	} else {
		t.Logf("%d messages, %d not answered within 3 s; half of them within %v, the last after %v", all, late, b.took[len(b.took)/2].Round(time.Millisecond), b.took[len(b.took)-1].Round(time.Millisecond))
	}
}

// After every way of a session was cut amid an upload, and others were made in
// their place one after another, it goes on, and does not stop later.
func TestAnUploadGoesOnAfterItsWaysWereCut(t *testing.T) {
	b, begin := newSlowBench(t, 90<<10, 70*time.Millisecond)
	first := b.line.way(t, b.a, b.b, false, nil)
	time.Sleep(300 * time.Millisecond)
	beside := b.line.way(t, b.a, b.b, false, nil)
	begin()
	if longest := b.goesOn(4 * time.Second); longest > 2*time.Second {
		t.Errorf("nothing of the upload came for %v", longest)
	}
	first.cut.Store(true)
	beside.cut.Store(true)
	time.Sleep(2500 * time.Millisecond)
	third := b.line.way(t, b.a, b.b, true, nil)
	time.Sleep(time.Second)
	b.a.leave(first.wayA)
	b.a.leave(beside.wayA)
	time.Sleep(300 * time.Millisecond)
	b.a.leave(third.wayA)
	time.Sleep(700 * time.Millisecond)
	b.line.way(t, b.a, b.b, false, nil)
	if longest := b.goesOn(20 * time.Second); longest > 3*time.Second {
		t.Errorf("nothing of the upload came for %v", longest)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := time.Since(b.last); d > 3*time.Second {
		t.Errorf("no message was answered for %v", d)
	}
}

// A flow is found to be as quick as the line it goes over, its path as long as
// it is, and has about a second of the line under way, whatever the line; but
// where a second of it is more than a way may have under way at all, as much as
// that.
func TestAFlowIsFoundAsQuickAsItsLine(t *testing.T) {
	c := &serverDurable
	most := float64(c.wayWindow)
	for _, tc := range []struct {
		rate float64 // bytes a second
		path time.Duration
	}{{10_000, 140 * time.Millisecond}, {20_000, 140 * time.Millisecond}, {90_000, 140 * time.Millisecond}, {90_000, 900 * time.Millisecond}, {1_000_000, 60 * time.Millisecond}, {7_500_000, 140 * time.Millisecond}} {
		var f flow
		type piece struct {
			n  int
			g  given
			at time.Time
		}
		var under []piece
		start := time.Now()
		now, free := start, start
		short := 0
		for now.Before(start.Add(30 * time.Second)) {
			for len(under) > 0 && !under[0].at.After(now) {
				p := under[0]
				under = under[1:]
				f.comes(p.n, p.g, p.at, p.at)
			}
			for f.under < f.room(c, now) {
				n := step(f.room(c, now))
				if free.Before(now) {
					free = now
				}
				free = free.Add(time.Duration(float64(n) / tc.rate * 1e9))
				under = append(under, piece{n, f.give(n, true, now), free.Add(tc.path)})
			}
			if free.Before(now) && now.Sub(start) > 5*time.Second {
				short++ // the line had nothing to carry
			}
			now = now.Add(5 * time.Millisecond)
		}
		if r, known := f.rate(); !known || r < 0.85*tc.rate || r > 1.25*tc.rate {
			t.Errorf("%.0f bytes a second, %v: found to be %.0f", tc.rate, tc.path, r)
		}
		// But for a line so slow that the least there is under way takes long,
		// or so quick that it is never without a queue.
		queue := max(2*time.Second/5, time.Duration(roomLeast/tc.rate*1e9))
		if least := f.least; least < tc.path || least > tc.path+queue && tc.rate < most {
			t.Errorf("%.0f bytes a second, %v: its path found to take %v", tc.rate, tc.path, least)
		}
		want := min(tc.rate*max(1, 0.5+tc.path.Seconds()), most)
		f.low = false
		room := f.room(c, now)
		if float64(room) < 0.8*want || float64(room) > 1.7*want {
			t.Errorf("%.0f bytes a second, %v: %d bytes under way, not about %.0f", tc.rate, tc.path, room, want)
		}
		if share := float64(short) * 0.005 / 25; share > 0.1 {
			t.Errorf("%.0f bytes a second, %v: the line had nothing to carry for %.0f %% of the time", tc.rate, tc.path, 100*share)
		}
	}
}

// How long this end's own queue is shows by the far end's clock, however far that is from
// this end's, and however long its word waits there behind what it sends itself: beside an
// upload a download has as much of the line under way as without, and no more.
func TestAFlowKnowsItsOwnQueue(t *testing.T) {
	const (
		rate = 40_000 // bytes a second
		path = 230 * time.Millisecond
	)
	for _, behind := range []time.Duration{0, time.Second} {
		for _, clock := range []time.Duration{0, -time.Hour, 26 * time.Hour} {
			type piece struct {
				n           int
				g           given
				comes, told time.Time
			}
			var (
				f     flow
				under []piece
			)
			start := time.Now()
			now, free, idle, longest := start, start, 0, time.Duration(0)
			for ; now.Before(start.Add(50 * time.Second)); now = now.Add(5 * time.Millisecond) {
				if len(under) > 0 && !under[0].told.After(now) {
					p := under[0]
					under = under[1:]
					f.comes(p.n, p.g, p.comes.Add(clock), now)
				}
				for f.under < f.room(&serverDurable, now) {
					n := step(f.room(&serverDurable, now))
					free = later(free, now).Add(time.Duration(float64(n) / rate * 1e9))
					comes := free.Add(path / 2)
					told := comes.Add(path / 2)
					if now.Sub(start) > 2*time.Second {
						told = told.Add(behind) // the upload begins
					}
					under = append(under, piece{n, f.give(n, true, now), comes, told})
				}
				if now.Sub(start) < 10*time.Second {
					continue
				}
				if longest = max(longest, free.Sub(now)); free.Before(now) {
					idle++
				}
			}
			if longest > 1200*time.Millisecond || longest < 400*time.Millisecond {
				t.Errorf("its word %v behind, its clock %v from this one: up to %v waited", behind, clock, longest)
			}
			if idle > 8000/20 {
				t.Errorf("its word %v behind, its clock %v from this one: the line was idle for %d of 8000", behind, clock, idle)
			}
		}
	}
}

// What a way was given that had gone on another before may have come there: that the far
// end has it says neither that there is room on this one nor how quick it is. A ping that
// went after it says so, or something that went on this one alone.
func TestWhatCameOnAnotherWaySaysNothingOfThisOne(t *testing.T) {
	d := newDurable(serverDurable, nil)
	w := &way{wake: make(chan struct{}, 1)}
	start := time.Now()
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	w.goes(span{0, 8000}, true, true, at(0))
	w.goes(span{8000, 16000}, true, true, at(0))
	ping := w.flow.give(0, true, at(1))
	put := w.put
	if d.tells(w) {
		t.Error("what went on another way before is waited for to tell that there is room")
	}
	w.has(16000, at(5), at(5))
	if r, _ := w.flow.rate(); w.flow.under != 16000 || r != 0 || w.inflightLen != 0 {
		t.Errorf("the far end has it by another way: %d bytes under way on this one, %.0f a second, %d still to be told of", w.flow.under, r, w.inflightLen)
	}
	w.goes(span{16000, 20000}, false, true, at(10))
	if !d.tells(w) {
		t.Error("what went on this way alone is not waited for")
	}
	w.passed(put, ping, at(400), at(500))
	if r, _ := w.flow.rate(); w.flow.under != 4000 || r < 30_000 || r > 40_000 {
		t.Errorf("a ping after it came: %d bytes under way, %.0f a second", w.flow.under, r)
	}
	w.goes(span{0, 1000}, true, true, at(510))
	w.goes(span{20000, 21000}, false, true, at(510))
	w.has(21000, at(700), at(800))
	if w.flow.under != 0 || len(w.laid) != 0 {
		t.Errorf("what went after it, on this way alone, came: %d bytes under way", w.flow.under)
	}
}

// What the far end has of what was put on a way counts as taken there at once, also where it
// had gone on another before: where a network stops each connection after its first packets,
// amid an upload, the engine knows by it that one carries, before anything that is asked
// behind the upload could be answered (engine.provesTaken); and a way on which that comes is
// slow, and not stopped.
func TestWhatGoesAgainIsTaken(t *testing.T) {
	d := newDurable(clientDurable, nil)
	w := &way{wake: make(chan struct{}, 1)}
	d.ways, d.primary = []*way{w}, w
	start := time.Now()
	at := func(ms int) time.Time { return start.Add(time.Duration(ms) * time.Millisecond) }
	taken := func(when string, want uint64) {
		t.Helper()
		if own, ok := d.wayState(w); !ok || own.Taken != want {
			t.Errorf("%s: %d bytes taken, not %d", when, own.Taken, want)
		}
	}
	w.askedAt, w.askedCame = at(0), w.taken()
	w.goes(span{0, 16000}, true, true, at(0))
	w.goes(span{16000, 32000}, true, true, at(0))
	taken("nothing came yet", 0)
	w.has(20000, at(900), at(1000))
	taken("a part of what goes again came", 20000)
	if !d.moves(w, at(1100)) {
		t.Error("a way on which what goes again comes is taken for one that is stopped")
	}
	w.goes(span{50000, 54000}, false, true, at(1100))
	ping := w.flow.give(0, true, at(1100))
	put := w.put
	w.goes(span{54000, 55000}, false, true, at(1200))
	w.passed(put, ping, at(1500), at(1600))
	taken("a ping after all but the last came", 36000)
	w.has(51000, at(1700), at(1800))
	taken("the far end has some of that in the session's order too", 36000)
	w.spans()
	taken("the rest goes on another way", 36000)
}

// What is lost, and lost again, holds up all that went after it for some seconds. It is not
// taken for a path that takes as long, not even as it is looked for how long that is, once a
// minute: ten times as much would be under way for the next minute, all that is said behind it,
// and another connection taken for much quicker. But a path that did get longer is known by it
// before long, as it is looked at or between.
func TestAStallIsNoLongPath(t *testing.T) {
	const (
		short = 230 * time.Millisecond
		long  = 2200 * time.Millisecond
	)
	for _, tc := range []struct {
		name   string
		rate   float64 // bytes a second
		longer bool
		at     time.Duration // 0: as it is looked at
	}{
		{"all held up as it is looked at", 20_000, false, 0},
		{"longer as it is looked at", 20_000, true, 0},
		{"longer between, 20 KB/s", 20_000, true, 20 * time.Second},
		{"longer between, 40 KB/s", 40_000, true, 20 * time.Second},
	} {
		type piece struct {
			n           int
			g           given
			comes, told time.Time
		}
		var (
			f     flow
			under []piece
		)
		start := time.Now()
		path, now, free, last := short, start, start, start
		var stood time.Time // since when all is held up, or the path is long
		var most time.Duration
		came := 0
		for ; stood.IsZero() || now.Sub(stood) < 100*time.Second; now = now.Add(5 * time.Millisecond) {
			if now.Sub(start) > 3*time.Minute {
				t.Fatalf("%s: it is not looked at", tc.name)
			}
			for len(under) > 0 && !under[0].told.After(now) {
				p := under[0]
				under = under[1:]
				f.comes(p.n, p.g, p.comes, now)
				if !stood.IsZero() && now.Sub(stood) > 40*time.Second {
					came += p.n
				}
			}
			for f.under < f.room(&serverDurable, now) {
				n := step(f.room(&serverDurable, now))
				if stood.IsZero() && (tc.at == 0 && f.low || tc.at > 0 && now.Sub(start) >= tc.at) {
					if stood = now; tc.longer {
						path = long
					}
				}
				free = later(free, now).Add(time.Duration(float64(n) / tc.rate * 1e9))
				comes := free.Add(path / 2)
				if held := stood.Add(2600 * time.Millisecond); !tc.longer && !stood.IsZero() && comes.Before(held) {
					comes = held
				}
				last = later(last, comes)
				under = append(under, piece{n, f.give(n, true, now), last, last.Add(path / 2)})
			}
			if !stood.IsZero() && now.Sub(stood) > 3*time.Second {
				most = max(most, free.Sub(now))
			}
		}
		if !tc.longer && most > 2*time.Second {
			t.Errorf("%s: up to %v waited after that", tc.name, most.Round(10*time.Millisecond))
		}
		if got := float64(came) / 60 / tc.rate; tc.longer && got < 0.85 {
			t.Errorf("%s: %.0f %% of what the line carries came", tc.name, 100*got)
		}
	}
}

// What little goes over a flow, before there is much to go, does not tell how
// quick it is: of an upload that begins then there is as much under way at first
// as where nothing went before. On a quick line it waits for no more than TCP has
// it wait: that lets twice as much out for each round trip, from ten packets on.
func TestAnUploadBeginsAsQuickAfterALittle(t *testing.T) {
	const (
		path  = 140 * time.Millisecond
		acked = 20 * time.Millisecond // what the far end waits before it says so
	)
	upload := func(size int, before, paced bool) time.Duration {
		var f flow
		c := &clientDurable
		now := time.Now()
		if before {
			for range 10 {
				g := f.give(700, false, now)
				now = now.Add(path + acked)
				f.comes(700, g, now, now)
				now = now.Add(500 * time.Millisecond)
			}
		}
		type piece struct {
			n int
			g given
		}
		start, given, came, window := now, 0, 0, 14_600
		var under []piece
		for came < size {
			for room := f.room(c, now); given < size && (!paced || f.under < room); {
				n := min(step(room), size-given)
				under = append(under, piece{n, f.give(n, given+n < size, now)})
				given += n
			}
			out := min(window, given-came) // goes out in this round trip
			window += out                  // more by what came
			now = now.Add(path)
			at := now.Add(acked)
			for came += out; len(under) > 0 && under[0].n <= out; under = under[1:] {
				out -= under[0].n
				f.comes(under[0].n, under[0].g, at, at)
			}
			if len(under) > 0 && out > 0 {
				p := under[0]
				f.comes(out, p.g, at, at)
				under[0].n -= out
			}
			if paced {
				now = at
			}
		}
		return now.Sub(start)
	}
	for _, size := range []int{1 << 20, 3 << 20} {
		free := upload(size, false, false)
		for _, before := range []bool{false, true} {
			// Each round trip is longer by what the far end waits.
			if took := upload(size, before, true); took > free*(path+acked)/path {
				t.Errorf("%d MiB, a little having gone before: %v; it takes %v, and %v with nothing held back", size>>20, before, took, free)
			}
		}
	}
	c := &xhttpClient{}
	now := time.Now()
	c.posts.comes(700, c.posts.give(700, false, now), now.Add(path), now.Add(path))
	if n := c.postSize(); n != xhttpFirstPost {
		t.Errorf("a POST after a small one carries %d bytes", n)
	}
}

// A POST carries about what goes up in a quarter of a second, as POSTs were
// found to go, so that the server has what is in it soon.
func TestAPostIsAsLargeAsTheLineIsQuick(t *testing.T) {
	c := &xhttpClient{}
	if n := c.postSize(); n != xhttpFirstPost {
		t.Errorf("the first: %d bytes", n)
	}
	for _, tc := range []struct {
		rate, want int
	}{{10_000, xhttpLeastPost}, {90_000, 22_500}, {400_000, 100_000}, {8_000_000, xhttpMaxPost}} {
		c := &xhttpClient{}
		now := time.Now()
		for range 40 {
			n := c.postSize()
			g := c.posts.give(n, true, now)
			now = now.Add(time.Duration(float64(n) / float64(tc.rate) * 1e9))
			c.posts.comes(n, g, now, now)
		}
		if n := c.postSize(); float64(n) < 0.9*float64(tc.want) || float64(n) > 1.1*float64(tc.want) {
			t.Errorf("on a line of %d bytes a second: %d bytes, not about %d", tc.rate, n, tc.want)
		}
	}
}

// roundTrip is what a request gets, as a function.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Four POSTs are under way at a time, whatever waits going together in the next;
// but what fills one goes at once beside them where all go over one connection,
// so that an upload does not wait behind small ones.
func TestAPostThatIsFullDoesNotWait(t *testing.T) {
	for _, one := range []bool{true, false} {
		sizes := make(chan int, 64)
		answer := make(chan struct{})
		s := &XHTTP{}
		s.logger = slog.New(slog.DiscardHandler)
		c := &xhttpClient{s: s, conn: newXHTTPConn(nil, nil), base: "http://server.test/way"}
		c.rt = &xhttpRequests{h2: one, close: func() {}, RoundTripper: roundTrip(func(r *http.Request) (*http.Response, error) {
			n, _ := io.Copy(io.Discard, r.Body)
			sizes <- int(n)
			select {
			case <-answer:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
		})}
		c.ctx, c.cancel = context.WithCancel(context.Background())
		go c.packetsUp()
		under := func() (n []int) {
			for {
				select {
				case s := <-sizes:
					n = append(n, s)
				case <-time.After(100 * time.Millisecond):
					return n
				}
			}
		}
		for range xhttpPosts {
			c.conn.Write(make([]byte, 100))
			if n := under(); !slices.Equal(n, []int{100}) {
				t.Fatalf("over one connection %v: a small one goes as %v", one, n)
			}
		}
		c.conn.Write(make([]byte, 100))
		if n := under(); len(n) > 0 {
			t.Errorf("over one connection %v: beside four small ones another small one goes: %v", one, n)
		}
		c.conn.Write(make([]byte, 40*xhttpFirstPost))
		n := under()
		switch full := slices.Repeat([]int{xhttpFirstPost}, xhttpPostsFull-xhttpPosts); {
		case one && !slices.Equal(n, full):
			t.Errorf("beside four small ones full ones go as %v", n)
		case !one && len(n) > 0:
			t.Errorf("over connections of their own, beside four others go %v", n)
		}
		close(answer)
		if n := under(); len(n) == 0 {
			t.Errorf("over one connection %v: once they are answered nothing more goes", one)
		}
		c.close()
	}
}

// goesOver has f fill, for so long from start on, a line that takes rate bytes a second, path
// there and back, and returns after how long it first carried nine tenths of what it can for a
// whole path.
func goesOver(f *flow, c *durableConfig, start time.Time, rate float64, path, long time.Duration) (full time.Duration) {
	type piece struct {
		n  int
		g  given
		at time.Time
	}
	var under []piece
	now, free := start, start
	came := map[time.Duration]int{} // in each hundredth of a second
	for ; now.Before(start.Add(long)); now = now.Add(10 * time.Millisecond) {
		for len(under) > 0 && !under[0].at.After(now) {
			p := under[0]
			under = under[1:]
			f.comes(p.n, p.g, p.at, p.at)
			came[now.Sub(start)] += p.n
		}
		for f.under < f.room(c, now) {
			n := step(f.room(c, now))
			free = later(free, now).Add(time.Duration(float64(n) / rate * 1e9))
			under = append(under, piece{n, f.give(n, true, now), free.Add(path)})
		}
		if full > 0 || now.Sub(start) < path {
			continue
		}
		n := 0
		for at := now.Sub(start); at > now.Sub(start)-path; at -= 10 * time.Millisecond {
			n += came[at]
		}
		if float64(n) > 0.9*rate*path.Seconds() {
			full = now.Sub(start)
		}
	}
	return full
}

// A connection that is made while the one before it over the same way in has much under way
// begins with what is known of the path: its own first word waits behind the other's. So does
// one that is made after that is gone. Of another way in nothing is known.
func TestAConnectionMadeAnewKnowsItsPath(t *testing.T) {
	const path, waited = 240 * time.Millisecond, 1700 * time.Millisecond
	d := newDurable(serverDurable, nil)
	attach := func(name string) *way {
		a, b := net.Pipe()
		go io.Copy(io.Discard, b)
		t.Cleanup(func() { a.Close(); b.Close() })
		w, err := d.attachWay(a, 0, wayOptions{name: name, times: true})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	answered := func(w *way, took time.Duration) (path time.Duration) {
		d.mu.Lock()
		defer d.mu.Unlock()
		now := time.Now()
		g := w.flow.give(1000, true, now)
		w.flow.comes(1000, g, now.Add(took-120*time.Millisecond), now.Add(took))
		return w.flow.path
	}
	first := attach("scrambled:9443")
	if got := answered(first, path); got != path {
		t.Fatalf("the first way's path is found to take %v", got)
	}
	if got := answered(attach("scrambled:9443"), waited); got != path {
		t.Errorf("beside the first: %v", got)
	}
	if got := answered(attach("quic:443"), waited); got != waited {
		t.Errorf("another way in: %v", got)
	}
	d.mu.Lock()
	ways := slices.Clone(d.ways)
	d.mu.Unlock()
	last := attach("ssh:22")
	for _, w := range ways {
		d.drop(w, errLeft, false, false)
	}
	if got := answered(attach("scrambled:9443"), waited); got != path {
		t.Errorf("once all were gone: %v", got)
	}
	if got := answered(last, waited); got != waited {
		t.Errorf("the last way in: %v", got)
	}
	d.Close()
}

// Over a line that carries much for the first second, and then a seventh of that, as one that
// loses packets does for a TCP that began quick, it is found soon how quick it is then: how
// quick it was found as it grew does not stand.
func TestAWayThatSlowsDownAsItBegins(t *testing.T) {
	const path = 250 * time.Millisecond
	var f flow
	start := time.Now()
	goesOver(&f, &serverDurable, start, 420_000, path, 1200*time.Millisecond)
	if f.grewAt.IsZero() || f.quick < 200_000 {
		t.Fatalf("after 1.2 s it is found to be %.0f, and no longer being found: %v", f.quick, f.grewAt.IsZero())
	}
	f.under = 0
	goesOver(&f, &serverDurable, start.Add(1200*time.Millisecond), 60_000, path, 3*time.Second)
	if f.quick > 80_000 {
		t.Errorf("3 s after the line got slow it is found to be %.0f", f.quick)
	}
}

// A way that begins on a line where another program's download has its queue, so that a word
// takes long, is as quick as it can be within some round trips: what is found is believed at
// once as long as it grows. Once it is found it goes by what comes, up and down.
func TestHowQuickAFlowIsIsFoundSoon(t *testing.T) {
	for _, rate := range []float64{40_000, 400_000, 2_000_000} {
		const path = 700 * time.Millisecond
		var f flow
		start := time.Now()
		full := goesOver(&f, &serverDurable, start, rate, path, 20*time.Second)
		if full == 0 || full > 10*path {
			t.Errorf("%.0f bytes a second, %v there and back: as quick as it can be after %v", rate, path, full)
		} else {
			t.Logf("%.0f bytes a second, %v there and back: as quick as it can be after %v", rate, path, full)
		}
		if !f.grewAt.IsZero() {
			t.Errorf("%.0f bytes a second: how quick it is is being found yet after 20 s", rate)
		}
		f.under = 0
		if goesOver(&f, &serverDurable, start.Add(20*time.Second), rate/2, path, 10*time.Second); f.quick > 0.6*rate {
			t.Errorf("%.0f bytes a second, then half of it: found to be %.0f", rate, f.quick)
		}
	}
}

// At the server, a way that is quick may have twice as much under way as is a second's, and
// one that is not may not.
func TestAQuickWayMayHaveMoreUnderWay(t *testing.T) {
	const path = 100 * time.Millisecond
	for _, tc := range []struct {
		rate, loose, seconds float64
	}{{100_000, quickFrom, 1}, {1_000_000, quickFrom, 2}, {1_000_000, 0, 1}, {100_000, burstsFrom, 1}, {250_000, burstsFrom, 2}} {
		f := flow{loose: tc.loose}
		goesOver(&f, &serverDurable, time.Now(), tc.rate, path, 20*time.Second)
		f.low = false
		if room := float64(f.room(&serverDurable, f.knownAt)) / tc.rate; room < 0.8*tc.seconds || room > 1.25*tc.seconds {
			t.Errorf("%.0f bytes a second, more from %.0f on: %.1f s of it under way", tc.rate, tc.loose, room)
		}
	}
}
