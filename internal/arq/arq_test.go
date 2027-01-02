// SPDX-License-Identifier: AGPL-3.0-or-later

package arq

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/xtaci/kcp-go/v5"
)

// way is a way over DNS as a session has it: so many queries a second go from one end, each
// with room for up of the one end's packets, and each is answered by the other, with room for
// down of its; some of either are lost, and some take longer than others.
type way struct {
	client, server *Conn
	each           time.Duration // between two queries
	up, down       int
	lossUp         float64
	lossDown       float64
	trips          []time.Duration // of the resolvers, there and back, one after another
	silent         func(at time.Duration) bool

	mu                       sync.Mutex
	queries, empty, answered int
	carried                  int // bytes of the server's packets that came
}

// run asks till done is closed.
func (w *way) run(done <-chan struct{}) {
	began := time.Now()
	tick := time.NewTicker(w.each)
	defer tick.Stop()
	fill := func(c *Conn, room int) (out [][]byte) {
		for p := c.Next(room, true); p != nil; p = c.Next(room, true) {
			out = append(out, p)
			room -= len(p) + 2
		}
		return out
	}
	for n := 0; ; n++ {
		select {
		case <-done:
			return
		case <-tick.C:
		}
		packets := fill(w.client, w.up)
		trip := w.trips[n%len(w.trips)]
		w.mu.Lock()
		w.queries++
		w.mu.Unlock()
		lost := func(p float64) bool {
			return mrand.Float64() < p || w.silent != nil && w.silent(time.Since(began))
		}
		if lost(w.lossUp) {
			continue
		}
		time.AfterFunc(trip/2, func() {
			for _, p := range packets {
				w.server.Input(p)
			}
			answer := fill(w.server, w.down)
			if lost(w.lossDown) {
				return
			}
			time.AfterFunc(trip/2, func() {
				w.mu.Lock()
				if w.answered++; len(answer) == 0 {
					w.empty++
				}
				for _, p := range answer {
					w.carried += len(p)
				}
				w.mu.Unlock()
				for _, p := range answer {
					w.client.Input(p)
				}
			})
		})
	}
}

// kcpLeast is the smallest packet that a session is made of: in names that are to look like
// others' little has room.
const kcpLeast = 50

func pair(mtuUp, mtuDown int) (client, server *Conn) {
	return New(7, mtuUp, nil, nil), New(7, mtuDown, nil, nil)
}

// sends has from say size bytes, which to is to get as they were, and returns how long that took.
func sends(t *testing.T, from, to *Conn, size int) time.Duration {
	t.Helper()
	want := make([]byte, size)
	rand.Read(want)
	began := time.Now()
	go from.Write(want)
	got := make([]byte, size)
	if _, err := io.ReadFull(to, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("what came is not what was said")
	}
	return time.Since(began)
}

func TestBothWaysOverAWayThatLoses(t *testing.T) {
	for _, tc := range []struct {
		loss     float64
		up, down int
	}{{0, 121, 930}, {0.1, 121, 930}, {0.4, 121, 930}, {0.1, kcpLeast, 173}} {
		t.Run(fmt.Sprint(tc), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, s := pair(tc.up, tc.down)
				w := &way{client: c, server: s, each: 20 * time.Millisecond, up: tc.up, down: tc.down, lossUp: tc.loss, lossDown: tc.loss,
					trips: []time.Duration{150 * time.Millisecond, 400 * time.Millisecond}}
				done := make(chan struct{})
				go w.run(done)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					d := sends(t, s, c, 200<<10)
					t.Logf("down 200 KB in %v, %+v", d, s.Stats())
				}()
				go func() {
					defer wg.Done()
					d := sends(t, c, s, 20<<10)
					t.Logf("up 20 KB in %v, %+v", d, c.Stats())
				}()
				wg.Wait()
				close(done)
				c.Close()
				s.Close()
			})
		})
	}
}

// What the link lets through is what the session gets: with a third of all lost, as little as
// may be goes twice.
func TestWhatIsLostGoesAgainOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(121, 173)
		w := &way{client: c, server: s, each: 15 * time.Millisecond, up: 121, down: 173, lossUp: 0.2, lossDown: 0.2,
			trips: []time.Duration{200 * time.Millisecond, 300 * time.Millisecond, 250 * time.Millisecond}}
		done := make(chan struct{})
		go w.run(done)
		const size = 100 << 10
		d := sends(t, s, c, size)
		close(done)
		w.mu.Lock()
		defer w.mu.Unlock()
		t.Logf("%d queries, %d answers, %d of them empty, in %v; %+v", w.queries, w.answered, w.empty, d, s.Stats())
		if best := float64(w.answered) * (173 - headerLen); size < 0.75*best {
			t.Errorf("%d answers would have brought %.0f bytes, and brought %d", w.answered, best, size)
		}
		c.Close()
		s.Close()
	})
}

// before is an end as Novra had it until core v0.109.0, kcp-go's, over a link of its own.
type before struct {
	in   chan []byte
	out  chan []byte
	over chan struct{}
}

type beforeAddr struct{}

func (beforeAddr) Network() string { return "before" }
func (beforeAddr) String() string  { return "before" }

func newBefore() *before {
	return &before{in: make(chan []byte, 1024), out: make(chan []byte, 1024), over: make(chan struct{})}
}

func (o *before) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case b := <-o.in:
		return copy(p, b), beforeAddr{}, nil
	case <-o.over:
		return 0, nil, net.ErrClosed
	}
}

func (o *before) WriteTo(p []byte, _ net.Addr) (int, error) {
	select {
	case o.out <- bytes.Clone(p):
	default:
	}
	return len(p), nil
}

func (o *before) Close() error                     { close(o.over); return nil }
func (o *before) LocalAddr() net.Addr              { return beforeAddr{} }
func (o *before) SetDeadline(time.Time) error      { return nil }
func (o *before) SetReadDeadline(time.Time) error  { return nil }
func (o *before) SetWriteDeadline(time.Time) error { return nil }

func setBefore(t *testing.T, k *kcp.UDPSession, mtu int) {
	t.Helper()
	k.SetStreamMode(true)
	k.SetNoDelay(0, 0, 0, 1)
	k.SetWindowSize(128, 256)
	if !k.SetMtu(mtu) {
		t.Fatal("no such MTU")
	}
}

// An end of before, a client or a server, and one of now understand each other, both ways, where
// some is lost and comes in another order; and the one of before is sent no more than it takes.
func TestWithAnEndOfBefore(t *testing.T) {
	if testing.Short() {
		t.Skip("takes seconds")
	}
	for _, oldClient := range []bool{true, false} {
		t.Run(fmt.Sprintf("the client is the older %v", oldClient), func(t *testing.T) {
			t.Parallel()
			link := newBefore()
			defer link.Close()
			var c *Conn
			var k net.Conn
			mtu := 200
			if oldClient {
				s, err := kcp.NewConn2(beforeAddr{}, nil, 0, 0, link)
				if err != nil {
					t.Fatal(err)
				}
				setBefore(t, s, mtu)
				k, c = s, New(s.GetConv(), 600, nil, nil)
			} else {
				ln, err := kcp.ServeConn(nil, 0, 0, link)
				if err != nil {
					t.Fatal(err)
				}
				c = New(77, mtu, nil, nil)
				c.Write([]byte("?"))
				link.in <- c.Next(mtu, true)
				s, err := ln.AcceptKCP()
				if err != nil {
					t.Fatal(err)
				}
				setBefore(t, s, 600)
				if _, err := io.ReadFull(s, make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				k = s
			}
			defer c.Close()
			defer k.Close()
			done := make(chan struct{})
			defer close(done)
			lost := func() bool { return mrand.Float64() < 0.1 }
			go func() { // what the one of now sends, every 2 ms
				for {
					select {
					case <-done:
						return
					case <-time.After(2 * time.Millisecond):
					}
					if p := c.Next(1500, false); p != nil && !lost() {
						time.AfterFunc(time.Duration(10+mrand.IntN(30))*time.Millisecond, func() {
							select {
							case link.in <- p:
							case <-done:
							}
						})
					}
				}
			}()
			go func() {
				for {
					select {
					case p := <-link.out:
						if !lost() {
							time.AfterFunc(time.Duration(10+mrand.IntN(30))*time.Millisecond, func() { c.Input(p) })
						}
					case <-done:
						return
					}
				}
			}()
			var wg sync.WaitGroup
			for _, way := range [][2]net.Conn{{c, k}, {k, c}} {
				wg.Add(1)
				go func() {
					defer wg.Done()
					want, got := make([]byte, 150<<10), make([]byte, 150<<10)
					rand.Read(want)
					go way[0].Write(want)
					way[1].SetReadDeadline(time.Now().Add(20 * time.Second))
					if n, err := io.ReadFull(way[1], got); err != nil || !bytes.Equal(got, want) {
						t.Errorf("%T to %T: %d bytes came, %v", way[0], way[1], n, err)
					}
				}()
			}
			wg.Wait()
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.maps {
				t.Error("the one of before is taken for one that reads a map of what came")
			}
		})
	}
}

// What is said again of what came does not have an older end take a packet for longer under way
// than it was: by that it waits before it sends one again.
func TestAnOlderEndKnowsHowLongAPacketTakes(t *testing.T) {
	if testing.Short() {
		t.Skip("takes seconds")
	}
	link := newBefore()
	defer link.Close()
	k, err := kcp.NewConn2(beforeAddr{}, nil, 0, 0, link)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	setBefore(t, k, 200)
	c := New(k.GetConv(), 600, nil, nil)
	defer c.Close()
	go io.Copy(io.Discard, c)
	for i := range 400 { // 4 seconds
		if i%60 == 0 {
			k.Write([]byte("a word"))
		}
		select {
		case p := <-link.out:
			c.Input(p)
		default:
		}
		// An answer goes as there is something, or else with nothing that need go, a while after.
		if p := c.Next(600, i%25 == 0); p != nil {
			link.in <- p
		}
		time.Sleep(10 * time.Millisecond)
	}
	if took := k.GetSRTT(); took <= 0 || took > 200 {
		t.Errorf("a packet is taken to need %d ms, there and back, where it takes some 100", took)
	}
}

// What nobody reads at the far end stops the writer, after as much as that takes; and once it is
// read all goes on.
func TestTheFarEndThatReadsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(121, 530)
		w := &way{client: c, server: s, each: 5 * time.Millisecond, up: 121, down: 530, trips: []time.Duration{100 * time.Millisecond}}
		done := make(chan struct{})
		go w.run(done)
		const size = 2 << 20
		wrote := make(chan time.Time, 1)
		go func() {
			s.Write(make([]byte, size))
			wrote <- time.Now()
		}()
		time.Sleep(time.Minute)
		s.mu.Lock()
		made, under := s.next, s.next-s.una
		s.mu.Unlock()
		if made < Window || under > 1 {
			t.Errorf("%d segments were made, %d of them not known to have come", made, under)
		}
		read := time.Now()
		if n, err := io.ReadFull(c, make([]byte, size)); err != nil {
			t.Errorf("%d bytes came: %v", n, err)
		}
		// Of 506 bytes each, 200 a second.
		if d := time.Since(read); d > 20*time.Second {
			t.Errorf("the rest took %v", d)
		}
		<-wrote
		close(done)
		c.Close()
		s.Close()
	})
}

// After a silence, in which nothing goes either way, what was lost in it goes at once, and no
// later than it takes to see that it was.
func TestASilence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, s := pair(121, 530)
		const from, to = 5 * time.Second, 35 * time.Second
		w := &way{client: c, server: s, each: 20 * time.Millisecond, up: 121, down: 530, trips: []time.Duration{150 * time.Millisecond},
			silent: func(at time.Duration) bool { return at >= from && at < to }}
		done := make(chan struct{})
		go w.run(done)
		began := time.Now()
		sends(t, s, c, 1000)
		time.Sleep(from + time.Second - time.Since(began))
		sends(t, s, c, 1000)
		if d := time.Since(began) - to; d < 0 || d > time.Second {
			t.Errorf("what was said in the silence came %v after it", d)
		}
		if again := s.Stats().Again; again > 30*2 {
			t.Errorf("two packets went again %d times in the silence", again)
		}
		close(done)
		c.Close()
		s.Close()
	})
}

// How much may wait goes by how much goes in a moment: no more than that, and more than what
// goes until whoever writes has more.
func TestHowMuchWaits(t *testing.T) {
	for _, tc := range []struct {
		each, pause time.Duration // between two queries, and two writes
		least, most int
	}{
		{5 * time.Millisecond, 0, leastAhead, 25 << 10},
		{5 * time.Millisecond, 100 * time.Millisecond, 10 << 10, 40 << 10},
		{100 * time.Millisecond, 0, leastAhead, 4 << 10},
		{time.Second, 0, leastAhead, 1100},
	} {
		synctest.Test(t, func(t *testing.T) {
			c, s := pair(121, 530)
			w := &way{client: c, server: s, each: tc.each, up: 121, down: 530, trips: []time.Duration{150 * time.Millisecond}}
			done := make(chan struct{})
			go w.run(done)
			go io.Copy(io.Discard, c)
			var writes sync.WaitGroup
			writes.Add(1)
			go func() {
				defer writes.Done()
				for b := make([]byte, 32<<10); ; time.Sleep(tc.pause) {
					if _, err := s.Write(b[:max(s.Ahead(), 1)]); err != nil {
						return
					}
				}
			}()
			time.Sleep(30 * time.Second)
			if n := s.Ahead(); n < tc.least || n > tc.most {
				t.Errorf("with a query each %v, and a write %v after another, %d bytes wait, not %d to %d", tc.each, tc.pause, n, tc.least, tc.most)
			}
			close(done)
			c.Close()
			s.Close()
			writes.Wait()
		})
	}
}

// Whatever comes is taken without a word, and ends nothing.
func TestWhatIsNoPacket(t *testing.T) {
	c, s := pair(200, 200)
	defer c.Close()
	defer s.Close()
	for range 200 {
		c.Write(make([]byte, 100))
		p := c.Next(200, true)
		s.Input(p)
		if a := s.Next(200, true); a != nil {
			c.Input(a)
		}
		for range 50 {
			bad := bytes.Clone(p)
			for range 1 + mrand.IntN(4) {
				bad[4+mrand.IntN(len(bad)-4)] = byte(mrand.Int())
			}
			bad = bad[:mrand.IntN(len(bad)+1)]
			if ok := s.Input(bad); ok != (len(bad) >= headerLen) {
				t.Fatalf("%d bytes of the connection taken: %v", len(bad), ok)
			}
			c.Input(bad)
		}
	}
	for _, p := range [][]byte{nil, make([]byte, headerLen-1), {5, 0, 0, 0, cmdPush}} {
		if s.Input(p) {
			t.Errorf("% x taken", p)
		}
		if _, err := Begins(p); err == nil {
			t.Errorf("% x begins a connection", p)
		}
	}
	n, _ := pair(200, 200)
	n.Write([]byte("hello"))
	p := n.Next(200, true)
	if conv, err := Begins(p); err != nil || conv != 7 {
		t.Errorf("the first packet begins %d, %v", conv, err)
	}
	p[12] = beginsWithin
	if _, err := Begins(p); err == nil {
		t.Error("one of a connection that was before begins one")
	}
}

var _ net.Conn = (*Conn)(nil)
