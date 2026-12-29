// SPDX-License-Identifier: AGPL-3.0-or-later

package short

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// line is a line that carries connections: each packet takes half a round trip, and the
// network stops each connection after so many, both ways together, or after so long, without
// a word.
type line struct {
	rtt time.Duration

	mu     sync.Mutex
	limit  int           // packets; 0, any number
	lives  time.Duration // 0, for ever
	stands time.Time     // until when nothing goes through
	made   int
	cut    int // how many were stopped
	links  []*link
	// each, if set, is how many packets each connection is stopped after, those that making it
	// took (making) among them.
	each func() int
}

// making is how many packets it takes to make a connection, where the line counts them.
const making = 7

type link struct {
	l       *line
	made    time.Time
	packets int
	limit   int // its own, in place of the line's, 0 for none
	stopped bool
}

// end is one end of a connection.
type end struct {
	k      *link
	out    chan segment
	mu     sync.Mutex
	cond   *sync.Cond
	in     []byte
	peer   *end
	eof    bool
	closed bool
}

type segment struct {
	at time.Time
	b  []byte
	fi bool
}

func (l *line) conn() (a, b *end, k *link) {
	k = &link{l: l, made: time.Now()}
	mk := func() *end {
		e := &end{k: k, out: make(chan segment, 1<<14)}
		e.cond = sync.NewCond(&e.mu)
		return e
	}
	a, b = mk(), mk()
	a.peer, b.peer = b, a
	go a.carry()
	go b.carry()
	l.mu.Lock()
	l.made++
	l.links = append(l.links, k)
	if l.each != nil {
		k.packets, k.limit = making, l.each()
	}
	l.mu.Unlock()
	return a, b, k
}

// passes counts n packets, and reports whether they go through.
func (k *link) passes(n int) bool {
	k.l.mu.Lock()
	defer k.l.mu.Unlock()
	if k.stopped {
		return false
	}
	k.packets += n
	if limit := max(k.limit, k.l.limit); limit > 0 && k.packets > limit || k.l.lives > 0 && time.Since(k.made) > k.l.lives {
		k.stopped = true
		k.l.cut++
		return false
	}
	return true
}

func (e *end) carry() {
	for s := range e.out {
		if d := time.Until(s.at); d > 0 {
			time.Sleep(d)
		}
		e.k.l.mu.Lock()
		stands := e.k.l.stands
		e.k.l.mu.Unlock()
		if d := time.Until(stands); d > 0 {
			time.Sleep(d)
		}
		p := e.peer
		p.mu.Lock()
		p.in = append(p.in, s.b...)
		p.eof = p.eof || s.fi
		p.cond.Broadcast()
		p.mu.Unlock()
	}
}

func (e *end) Write(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, net.ErrClosed
	}
	for i := 0; i < len(p); i += 1400 {
		b := p[i:min(i+1400, len(p))]
		packets := 1
		if i/1400%2 == 0 {
			packets = 2 // and what acknowledges it
		}
		if e.k.passes(packets) {
			e.out <- segment{at: time.Now().Add(e.k.l.rtt / 2), b: bytes.Clone(b)}
		}
	}
	return len(p), nil
}

func (e *end) Read(p []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for len(e.in) == 0 {
		switch {
		case e.closed:
			return 0, net.ErrClosed
		case e.eof:
			return 0, io.EOF
		}
		e.cond.Wait()
	}
	n := copy(p, e.in)
	e.in = e.in[n:]
	return n, nil
}

func (e *end) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.closed = true
	if e.k.passes(1) {
		e.out <- segment{at: time.Now().Add(e.k.l.rtt / 2), fi: true}
	}
	close(e.out)
	e.cond.Broadcast()
	return nil
}

// pair is a stream over l, whose client makes connections as they are needed, each taking
// some round trips to make.
type pair struct {
	l        *line
	a, b     *Stream
	share    int
	stopped  int
	most     int // connections at once
	mu       sync.Mutex
	n        uint32
	making   int
	finished bool
	stays    bool // the share stays, however many are stopped before it is used up
	pokes    chan struct{}
}

func newPair(l *line, share int) *pair {
	p := &pair{l: l, share: share, pokes: make(chan struct{}, 1)}
	p.a = New(Config{RTT: l.rtt, Client: true, Changed: p.poke})
	p.b = New(Config{RTT: l.rtt})
	p.dial()
	go func() {
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-p.pokes:
			case <-tick.C:
			case <-p.a.Done():
				return
			}
			want, ready, most := p.a.Need(0)
			p.mu.Lock()
			p.most = max(p.most, connsMost-most)
			more := min(want-ready, most) - p.making
			p.making += max(more, 0)
			p.mu.Unlock()
			for range more {
				go func() {
					time.Sleep(4 * l.rtt)
					p.mu.Lock()
					p.making--
					p.mu.Unlock()
					p.dial()
				}()
			}
		}
	}()
	return p
}

func (p *pair) poke() {
	select {
	case p.pokes <- struct{}{}:
	default:
	}
}

func (p *pair) dial() {
	p.mu.Lock()
	p.n++
	h := Hello{N: p.n, Share: uint32(p.share), RTT: p.l.rtt}
	p.mu.Unlock()
	a, b, _ := p.l.conn()
	p.b.Add(b, h, nil)
	c, err := p.a.Add(a, h, nil)
	if err != nil {
		return
	}
	go func() {
		<-c.Done()
		if _, stopped := c.Over(); stopped {
			p.mu.Lock()
			defer p.mu.Unlock()
			if p.stopped++; !p.stays {
				p.share = max(p.share*8/10, Least) // the next has less to carry
			}
		}
	}()
}

// told is how many the client was told of that they were stopped.
func (p *pair) told() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopped
}

func (p *pair) close() {
	p.a.Close()
	p.b.Close()
	<-p.a.Done()
	<-p.b.Done()
	time.Sleep(time.Minute) // what is under way ends
}

// carries has each end send n bytes to the other, and reports how long that took.
func (p *pair) carries(t *testing.T, n int) time.Duration {
	t.Helper()
	began := time.Now()
	var all sync.WaitGroup
	for _, way := range [][2]*Stream{{p.a, p.b}, {p.b, p.a}} {
		sent := make([]byte, n)
		r := rand.NewChaCha8([32]byte{byte(n)})
		r.Read(sent)
		all.Go(func() {
			for at := 0; at < n; {
				m := min(1+rand.IntN(20000), n-at)
				if _, err := way[0].Write(sent[at : at+m]); err != nil {
					t.Error(err)
					return
				}
				at += m
			}
		})
		all.Go(func() {
			got := make([]byte, n)
			if _, err := io.ReadFull(way[1], got); err != nil {
				t.Error(err)
			} else if !bytes.Equal(got, sent) {
				t.Error("what came is not what went")
			}
		})
	}
	all.Wait()
	return time.Since(began)
}

const testRTT = 140 * time.Millisecond

// What goes over connections that the network stops after so many packets comes, in order
// and once, both ways at the same time, and none is stopped where their share is right.
func TestNoneIsStopped(t *testing.T) {
	for _, limit := range []int{131, 48, 0} {
		synctest.Test(t, func(t *testing.T) {
			l := &line{rtt: testRTT, limit: limit}
			packets := limit
			if limit == 0 {
				packets = 131
			}
			p := newPair(l, Share(packets, 0, 2.0/3))
			took := p.carries(t, 1<<20)
			st, other := p.a.Stats(), p.b.Stats()
			p.mu.Lock()
			most := p.most
			p.mu.Unlock()
			t.Logf("after %d packets: 1 MB each way in %v over %d connections, %d at once at the most; client %+v, server %+v", limit, took, st.Made, most, st, other)
			// Both ends may fill one at the same time, and it is stopped as it ends.
			if l.cut > 2 || st.Late+other.Late > 0 {
				t.Errorf("after %d packets: %d were stopped, %d and %d late", limit, l.cut, st.Late, other.Late)
			}
			if p.close(); p.told() > 0 {
				t.Errorf("%d were told to be stopped", p.told())
			}
		})
	}
}

// Where the network stops them before all of their share came all comes all the same,
// and the client is told of those stopped.
func TestStoppedBeforeTheirShare(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT, limit: 40}
		p := newPair(l, Share(131, 0, 2.0/3))
		took := p.carries(t, 300<<10)
		st := p.a.Stats()
		p.close()
		t.Logf("300 KB each way in %v; client %+v, %d told", took, st, p.told())
		if told := p.told(); told < 3 || told > l.cut {
			t.Errorf("told of %d stopped, of %d", told, l.cut)
		}
	})
}

// Where the network lets each connection live for so long and no longer, whatever it
// carries, those that stood ready are stopped as well as the one a word went on: the word
// does not wait for each of them to be found late in its turn.
func TestThoseThatStoodReadyAreStoppedToo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT}
		p := newPair(l, Share(131, 0, 2.0/3))
		p.carries(t, 300<<10)
		l.mu.Lock()
		l.lives = 1200 * time.Millisecond
		l.mu.Unlock()
		time.Sleep(2 * time.Second)
		go func() {
			b := make([]byte, 64)
			for {
				if _, err := io.ReadFull(p.b, b); err != nil {
					return
				}
				p.b.Write(b)
			}
		}()
		_, ready, _ := p.a.Need(0)
		b := make([]byte, 64)
		var longest time.Duration
		for i := range 20 {
			b[0] = byte(i)
			began := time.Now()
			p.a.Write(b)
			if _, err := io.ReadFull(p.a, b); err != nil || b[0] != byte(i) {
				t.Fatal(err, b[0])
			}
			took := time.Since(began)
			longest = max(longest, took)
			time.Sleep(max(500*time.Millisecond-took, 0))
		}
		t.Logf("%d stood ready; a word took %v at the longest; client %+v", ready, longest, p.a.Stats())
		if ready < 3 || longest > 2500*time.Millisecond {
			t.Errorf("%d stood ready, and a word took %v", ready, longest)
		}
		p.close()
	})
}

// A line that stands still for a while stops none: what waited goes on, and nothing is told
// to be stopped.
func TestTheLineStandsStill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT}
		p := newPair(l, Share(131, 0, 2.0/3))
		time.AfterFunc(500*time.Millisecond, func() { l.mu.Lock(); l.stands = time.Now().Add(4 * time.Second); l.mu.Unlock() })
		took := p.carries(t, 1<<20)
		p.close()
		t.Logf("in %v; client %+v", took, p.a.Stats())
		if told := p.told(); told > 0 {
			t.Errorf("%d were told to be stopped", told)
		}
		if took > 12*time.Second {
			t.Errorf("it took %v", took)
		}
	})
}

// ends is a stream's two ends over l, with a connection for each of shares.
func ends(l *line, shares ...int) (a, b *Stream) {
	a, b = New(Config{RTT: l.rtt, Client: true}), New(Config{RTT: l.rtt})
	for i, share := range shares {
		h := Hello{N: uint32(i + 1), Share: uint32(share), RTT: l.rtt}
		x, y, _ := l.conn()
		b.Add(y, h, nil)
		a.Add(x, h, nil)
	}
	return a, b
}

// fullWith is the share of a connection that is full once n bytes went on it.
func fullWith(n int) int { return leastRoom + counts(8+n) - 1 }

// A small word goes every half second, and one is lost with the last room of its connection:
// it goes again soon, though between any two things that are said of the others there is as
// long a while with nothing as there is where a line stands still for a moment.
func TestALostWordGoesAgainThoughOthersCome(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT}
		word := make([]byte, 100)
		a, b := ends(l, fullWith(len(word)), Share(131, 0, 1), Share(131, 0, 1))
		l.links[0].stopped = true
		time.AfterFunc(400*time.Millisecond, func() { b.Write([]byte("something else")) })
		go func() {
			for range 40 {
				a.Write(word)
				time.Sleep(500 * time.Millisecond)
			}
		}()
		began := time.Now()
		b.SetDeadline(began.Add(20 * time.Second))
		_, err := io.ReadFull(b, make([]byte, len(word)))
		took := time.Since(began)
		t.Logf("the word that was lost came after %v; client %+v", took, a.Stats())
		if err != nil || took > 2*time.Second {
			t.Errorf("the word that was lost came after %v, %v", took, err)
		}
		time.Sleep(20 * time.Second)
		a.Close()
		b.Close()
		time.Sleep(time.Minute)
	})
}

// A line stands still for less than what goes may take: once something comes again, what
// went meanwhile has the time it takes to be known to have come, and nothing goes twice.
func TestTheLineStandsStillForAMoment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: 114 * time.Millisecond}
		word := make([]byte, 100)
		a, b := ends(l, fullWith(len(word)), Share(131, 0, 1))
		b.Write(word)
		time.Sleep(l.rtt/2 + 5*time.Millisecond) // it came
		l.mu.Lock()
		l.stands = time.Now().Add(600 * time.Millisecond)
		l.mu.Unlock()
		a.Write(word)
		b.Write(word)
		time.Sleep(3 * time.Second)
		if st, other := a.Stats(), b.Stats(); st.Late+other.Late > 0 || st.Again+other.Again > 0 {
			t.Errorf("late where the line stood still: client %+v, server %+v", st, other)
		}
		a.Close()
		b.Close()
		time.Sleep(time.Minute)
	})
}

// talks has the client's end ask for a page again and again, and for a small word every so
// often, for d, and returns how long one of the words was waited for at the longest.
func (p *pair) talks(page int, every, d time.Duration) (longest time.Duration) {
	type asked struct {
		upto uint64 // it has come once so much has
		at   time.Time
		page bool
	}
	var mu sync.Mutex
	var due []asked
	var sum uint64
	ask := func(n int, page bool) {
		mu.Lock()
		defer mu.Unlock()
		sum += uint64(n)
		due = append(due, asked{sum, time.Now(), page})
		p.a.Write(binary.BigEndian.AppendUint32(make([]byte, 96), uint32(n)))
	}
	go func() {
		q, b := make([]byte, 100), make([]byte, max(page, 300))
		for {
			if _, err := io.ReadFull(p.b, q); err != nil {
				return
			}
			p.b.Write(b[:binary.BigEndian.Uint32(q[96:])])
		}
	}()
	pages := make(chan struct{}, 1)
	go func() {
		b := make([]byte, 32<<10)
		for came := uint64(0); ; {
			n, err := p.a.Read(b)
			if err != nil {
				return
			}
			mu.Lock()
			for came += uint64(n); len(due) > 0 && due[0].upto <= came; due = due[1:] {
				if due[0].page {
					pages <- struct{}{}
				} else {
					longest = max(longest, time.Since(due[0].at))
				}
			}
			mu.Unlock()
		}
	}()
	go func() {
		for {
			ask(page, true)
			select {
			case <-pages:
			case <-p.a.Done():
				return
			}
			time.Sleep(time.Second)
		}
	}()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(every) {
		ask(300, false)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, w := range due {
		if !w.page {
			longest = max(longest, time.Since(w.at))
		}
	}
	return longest
}

// The network stops each connection after a number of packets of its own, 27 to 68, many of
// them before their share is used up, while a page is asked for again and again and a small
// word every half second: whatever is lost, and wherever, goes again soon, and nothing is
// waited for long. In every third of such half minutes something took 4 to 25 seconds as long
// as what was under way had its time anew each time that something came (goesOn). In none of
// a thousand did anything take 4 since.
func TestNothingIsWaitedForLong(t *testing.T) {
	for _, c := range []struct {
		page  int
		every time.Duration
	}{{30 << 10, 500 * time.Millisecond}, {30 << 10, 450 * time.Millisecond}, {120 << 10, 500 * time.Millisecond}} {
		var longest []time.Duration
		for seed := range uint64(12) {
			synctest.Test(t, func(t *testing.T) {
				r := rand.New(rand.NewPCG(seed, uint64(c.page)))
				l := &line{rtt: 110 * time.Millisecond, each: func() int { return 27 + r.IntN(68-27+1) }}
				p := newPair(l, Share(65, making, 2.0/3))
				p.stays = true
				longest = append(longest, p.talks(c.page, c.every, 30*time.Second).Round(10*time.Millisecond))
				p.close()
			})
		}
		slices.Sort(longest)
		t.Logf("a page of %d KB, a word every %v: the longest wait of each half minute %v", c.page>>10, c.every, longest)
		if most := longest[len(longest)-1]; most > 5*time.Second {
			t.Errorf("a word was waited for for %v", most)
		}
	}
}

// The words of one end reach the other soon, one after another, for minutes, over few
// connections; and those nothing goes on are made anew now and then.
func TestSmallWords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT, limit: 131}
		p := newPair(l, Share(131, 0, 2.0/3))
		go func() {
			b := make([]byte, 64)
			for {
				if _, err := io.ReadFull(p.b, b); err != nil {
					return
				}
				p.b.Write(b)
			}
		}()
		b := make([]byte, 64)
		for i := range 400 {
			b[0] = byte(i)
			began := time.Now()
			p.a.Write(b)
			if _, err := io.ReadFull(p.a, b); err != nil || b[0] != byte(i) {
				t.Fatal(err, b[0])
			}
			if took := time.Since(began); took > testRTT+20*time.Millisecond {
				t.Errorf("word %d took %v", i, took)
			}
			time.Sleep(500*time.Millisecond - time.Since(began))
		}
		st := p.a.Stats()
		t.Logf("%+v", st)
		if l.cut > 0 || st.Late > 0 || st.Made > 40 {
			t.Errorf("%d cut, %+v", l.cut, st)
		}
		p.close()
	})
}

// Closed, a stream's far end reads all that was written, and then its end; deadlines are
// kept, and nothing is written after.
func TestStreamCloses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT}
		p := newPair(l, Share(131, 0, 2.0/3))
		p.a.SetDeadline(time.Now().Add(time.Second))
		if _, err := p.a.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read until its deadline: %v", err)
		}
		p.a.SetDeadline(time.Time{})
		p.a.Write(make([]byte, 100<<10))
		p.a.Close()
		if _, err := p.a.Write([]byte("x")); err == nil {
			t.Error("written once closed")
		}
		got, err := io.ReadAll(p.b)
		if err != nil || len(got) != 100<<10 {
			t.Errorf("read %d bytes, %v", len(got), err)
		}
		p.close()
	})
}

// That one end closes the stream is heard at once at the other, though that has much under
// way and the network stops the connections: the session goes on elsewhere, and what goes on
// this one is for nothing. And so is that a word on it was lost.
func TestTheEndIsHeardAtOnce(t *testing.T) {
	for i := range 20 {
		synctest.Test(t, func(t *testing.T) {
			l := &line{rtt: testRTT, limit: 60}
			p := newPair(l, Share(60, 0, 2.0/3))
			go io.Copy(io.Discard, p.a)
			go func() {
				b := make([]byte, 16<<10)
				for {
					if _, err := p.b.Write(b); err != nil {
						return
					}
				}
			}()
			ended := make(chan time.Time, 1)
			go func() {
				io.Copy(io.Discard, p.b)
				ended <- time.Now()
			}()
			for range 20 + i {
				p.a.Write([]byte("a small word"))
				time.Sleep(97 * time.Millisecond)
			}
			began := time.Now()
			p.a.Close()
			if took := (<-ended).Sub(began); took > 4*testRTT {
				t.Errorf("the end was heard after %v", took)
			}
			p.close()
		})
	}
}

// There may be only so many pieces ahead of the order, however small: a far end that sends
// more breaks the protocol.
func TestPiecesAheadAreBound(t *testing.T) {
	s := New(Config{})
	defer s.end(nil)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for i := range uint64(earlyMost) {
		if !s.take(2*i+1, []byte{1}, now) {
			t.Fatalf("piece %d ahead of the order was not taken", i)
		}
	}
	if s.take(2*earlyMost+1, []byte{1}, now) {
		t.Error("one more than earlyMost was taken")
	}
	if !s.take(0, []byte{1}, now) || s.received != 2 {
		t.Errorf("the one due was not taken: %d bytes in order", s.received)
	}
}

func TestHello(t *testing.T) {
	h := Hello{ID: [IDSize]byte{1, 2, 3}, N: 7, Share: 44000, RTT: 140 * time.Millisecond}
	back, err := ReadHello(h.Append(nil))
	if err != nil || back != h {
		t.Errorf("%+v, %v", back, err)
	}
	for _, bad := range [][]byte{nil, make([]byte, HelloSize), h.Append(nil)[:HelloSize-1]} {
		if _, err := ReadHello(bad); err == nil {
			t.Errorf("%v is taken for a hello", bad)
		}
	}
}

// Each number is one connection's alone, though its hello comes again, whether that comes by
// itself or with the connection; and one far behind the last is taken for one there was.
func TestEachNumberIsForOneConnection(t *testing.T) {
	var u numbers
	for _, tc := range []struct {
		n   uint32
		new bool
	}{
		{1, true}, {1, false}, {3, true}, {2, true}, {2, false}, {3, false}, {70, true}, {64, true}, {64, false}, {6, true},
		{numbersKept + 2, true}, {2, false}, {3, false}, {4, true}, {70, false}, {numbersKept + 70, true}, {70, false}, {71, true},
		{10 * numbersKept, true}, {71, false}, {10*numbersKept - 1, true}, {10*numbersKept - 1, false}, {9 * numbersKept, false},
		{1<<32 - 1, true}, {1<<32 - 1, false}, {1<<32 - 2, true}, {5, false},
	} {
		if got := u.take(tc.n); got != tc.new {
			t.Errorf("%d is taken for a new one: %v", tc.n, got)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		l := &line{rtt: testRTT}
		s := New(Config{RTT: testRTT})
		add := func(n uint32) error {
			a, b, _ := l.conn()
			defer a.Close()
			_, err := s.Add(b, Hello{N: n, Share: 20 << 10}, nil)
			return err
		}
		if err := add(1); err != nil {
			t.Fatal(err)
		}
		if add(1) == nil {
			t.Error("another connection of the same number")
		}
		if !s.Reserve(2) || s.Reserve(2) {
			t.Error("a hello is not taken once")
		}
		if err := add(2); err != nil {
			t.Errorf("the connection of a hello that came does not: %v", err)
		}
		if add(2) == nil || s.Reserve(1) {
			t.Error("and one more like it does")
		}
		s.Close()
		if s.Reserve(3) {
			t.Error("a hello is taken of a stream that is over")
		}
		<-s.Done()
		time.Sleep(time.Minute)
	})
}

// A connection that is used up, and on which all came, is let go by the client's end, as that
// takes one packet; and by the server's a good while later, where the client's did not.
func TestTheClientsEndLetsGo(t *testing.T) {
	for _, gone := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			l := &line{rtt: testRTT}
			a, b, k := l.conn()
			client, server := New(Config{RTT: testRTT, Client: true}), New(Config{RTT: testRTT})
			h := Hello{N: 1, Share: 8 << 10}
			ca, err := client.Add(a, h, nil)
			if err != nil {
				t.Fatal(err)
			}
			cb, err := server.Add(b, h, nil)
			if err != nil {
				t.Fatal(err)
			}
			server.Write(make([]byte, 7<<10))
			used := time.Now()
			io.ReadFull(client, make([]byte, 7<<10))
			time.Sleep(300 * time.Millisecond) // it is said that it came
			if gone {
				l.mu.Lock()
				k.stopped = true // and that it is let go never comes
				l.mu.Unlock()
			}
			<-ca.Done()
			if after := time.Since(used); after < closesAfter || after > closesAfter+testRTT+100*time.Millisecond {
				t.Errorf("the client let it go after %v", after)
			}
			<-cb.Done()
			after := time.Since(used)
			switch {
			case !gone && after > closesAfter+2*testRTT:
				t.Errorf("the server knows of it after %v", after)
			case gone && (after < closesLate || after > closesLate+100*time.Millisecond):
				t.Errorf("the server let it go after %v", after)
			}
			if st := server.Stats(); st.Late > 0 || st.Again > 0 {
				t.Errorf("the server's %+v", st)
			}
			client.Close()
			server.Close()
			<-client.Done()
			<-server.Done()
			time.Sleep(time.Minute)
		})
	}
}
