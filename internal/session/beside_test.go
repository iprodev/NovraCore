// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"encoding/binary"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// thinLine is a line, in made-up time, that carries so many bytes a second each way,
// whatever goes over it, and loses some of the packets, which go again.
type thinLine struct {
	mu     sync.Mutex
	rate   [2]float64 // from the client, and to it
	free   [2]time.Time
	delay  [2]time.Duration
	loss   float64
	random *rand.Rand
}

const (
	thinPacket = 1400
	// thinBuffer is what the system holds of what a way was given.
	thinBuffer = 512 << 10
)

// carry says when a packet that goes now has gone, and when it comes.
func (l *thinLine) carry(dir, size int) (gone, comes time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now := time.Now(); l.free[dir].Before(now) {
		l.free[dir] = now
	}
	takes := time.Duration(float64(size+60) / l.rate[dir] * 1e9)
	l.free[dir] = l.free[dir].Add(takes)
	gone, comes = l.free[dir], l.free[dir].Add(l.delay[dir])
	for l.random.Float64() < l.loss {
		// It goes again a round trip later.
		l.free[dir] = l.free[dir].Add(takes)
		comes = comes.Add(l.delay[0] + l.delay[1] + 10*time.Millisecond)
	}
	return gone, comes
}

// thinPipe is one direction of a connection over it, as TCP's: in order, and what is
// written waits in the system's buffer.
type thinPipe struct {
	given chan []byte
	going chan thinPiece
	over  chan struct{}
	once  sync.Once
	left  []byte
}

type thinPiece struct {
	b  []byte
	at time.Time
}

func (l *thinLine) pipe(dir int) *thinPipe {
	p := &thinPipe{given: make(chan []byte, thinBuffer/thinPacket), going: make(chan thinPiece, 1<<14), over: make(chan struct{})}
	go func() {
		var last time.Time
		for {
			select {
			case b := <-p.given:
				gone, at := l.carry(dir, len(b))
				if last = later(last, at); !p.until(gone) {
					return
				}
				p.going <- thinPiece{b, last}
			case <-p.over:
				return
			}
		}
	}()
	return p
}

// until waits until at, and reports whether the pipe is not over by then.
func (p *thinPipe) until(at time.Time) bool {
	t := time.NewTimer(time.Until(at))
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-p.over:
		return false
	}
}

func (p *thinPipe) Write(b []byte) (int, error) {
	for piece := range slices.Chunk(b, thinPacket) {
		select {
		case p.given <- slices.Clone(piece):
		case <-p.over:
			return 0, io.ErrClosedPipe
		}
	}
	return len(b), nil
}

func (p *thinPipe) Read(b []byte) (int, error) {
	for len(p.left) == 0 {
		select {
		case s := <-p.going:
			if !p.until(s.at) {
				return 0, io.EOF
			}
			p.left = s.b
		case <-p.over:
			return 0, io.EOF
		}
	}
	n := copy(b, p.left)
	p.left = p.left[n:]
	return n, nil
}

func (p *thinPipe) close() { p.once.Do(func() { close(p.over) }) }

type thinConn struct{ in, out *thinPipe }

func (c thinConn) Read(b []byte) (int, error)  { return c.in.Read(b) }
func (c thinConn) Write(b []byte) (int, error) { return c.out.Write(b) }
func (c thinConn) Close() error                { c.in.close(); c.out.close(); return nil }

// join has the two ends of a session joined by a connection over the line.
func (l *thinLine) join(t *testing.T, client, server *durable, o wayOptions) {
	up, down := l.pipe(0), l.pipe(1)
	hasClient, hasServer := client.hasReceived(), server.hasReceived()
	if _, err := client.attachWay(thinConn{down, up}, hasServer, o); err != nil {
		t.Fatal(err)
	}
	if _, err := server.attachWay(thinConn{up, down}, hasClient, o); err != nil {
		t.Fatal(err)
	}
}

// thinUser is someone on that line, all of whose applications are at it at once.
type thinUser struct {
	lanes    []func() net.Conn // a stream over each of the connections to the server
	over     chan struct{}
	down, up atomic.Int64

	mu              sync.Mutex
	messages, fresh []time.Duration // how long each took; an hour for one with no answer
}

const noAnswer = time.Hour

// serve is the far end of a stream: a download, an upload, or one that is asked so many
// bytes for so many.
func (u *thinUser) serve(s net.Conn) {
	kind := make([]byte, 1)
	if _, err := io.ReadFull(s, kind); err != nil {
		return
	}
	b := make([]byte, 32<<10)
	for err := error(nil); err == nil; {
		switch kind[0] {
		case 'd':
			_, err = s.Write(b)
		case 'u':
			var n int
			n, err = s.Read(b)
			u.up.Add(int64(n))
		default:
			if _, err = io.ReadFull(s, b[:4]); err != nil {
				return
			}
			asked, answer := binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
			if _, err = io.ReadFull(s, b[:asked]); err == nil {
				_, err = s.Write(b[:answer])
			}
		}
	}
}

// ask sends so many bytes on s, for so many.
func ask(s net.Conn, bytes, answer int) error {
	b := make([]byte, 4+bytes)
	binary.BigEndian.PutUint16(b, uint16(bytes))
	binary.BigEndian.PutUint16(b[2:], uint16(answer))
	_, err := s.Write(b)
	return err
}

// wait waits for d, and reports whether the user is not through by then.
func (u *thinUser) wait(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-u.over:
		return false
	}
}

func (u *thinUser) download(i int) {
	s := u.lanes[i%len(u.lanes)]()
	s.Write([]byte("d"))
	for b := make([]byte, 32<<10); ; {
		n, err := s.Read(b)
		if u.down.Add(int64(n)); err != nil {
			return
		}
	}
}

func (u *thinUser) upload() {
	s := u.lanes[0]()
	s.Write([]byte("u"))
	for b := make([]byte, 32<<10); ; {
		if _, err := s.Write(b); err != nil {
			return
		}
	}
}

// began notes in to that something began, and returns what notes that it is answered.
func (u *thinUser) began(to *[]time.Duration) (answered func()) {
	u.mu.Lock()
	defer u.mu.Unlock()
	i, at := len(*to), time.Now()
	*to = append(*to, noAnswer)
	return func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		(*to)[i] = time.Since(at)
	}
}

// chat sends a message every half second over one connection, and does not wait for the
// answer to one before the next.
func (u *thinUser) chat() {
	s := u.lanes[0]()
	s.Write([]byte("m"))
	sent := make(chan func(), 1<<10)
	go func() {
		for b := make([]byte, 64); ; {
			if _, err := io.ReadFull(s, b); err != nil {
				return
			}
			(<-sent)()
		}
	}()
	for u.wait(500 * time.Millisecond) {
		sent <- u.began(&u.messages)
		if ask(s, 64, 64) != nil {
			return
		}
	}
}

// opens opens a connection every five seconds, each on another lane: it is told that it is
// there, its TLS is begun, and it brings its first bytes.
func (u *thinUser) opens() {
	for i := 1; u.wait(5 * time.Second); i++ {
		go func() {
			answered := u.began(&u.fresh)
			s := u.lanes[i%len(u.lanes)]()
			defer s.Close()
			s.Write([]byte("t"))
			for _, a := range [][2]int{{20, 2}, {520, 3200}, {300, 1000}} {
				if ask(s, a[0], a[1]) != nil {
					return
				}
				if _, err := io.ReadFull(s, make([]byte, a[1])); err != nil {
					return
				}
			}
			answered()
		}()
	}
}

// share is how many of a hundred of took are under d.
func share(took []time.Duration, d time.Duration) float64 {
	n := 0
	for _, t := range took {
		if t < d {
			n++
		}
	}
	return 100 * float64(n) / float64(max(len(took), 1))
}

// Beside downloads on a slow line that loses packets, what else a user does goes on: a
// message, a name's answer among them, is there within three seconds, and a new connection
// brings its first bytes within eight. So it is with an upload beside, which neither end's
// own queue is taken for the other's for; on two lanes, each of which has its queue; and
// on a path that is long, or gets so. And the line has always something to carry.
func TestWhatGoesBesideADownloadIsAnswered(t *testing.T) {
	for _, c := range []struct {
		name               string
		rate               float64 // KB a second, each way
		path               time.Duration
		loss               float64
		lanes, downs, ups  int
		older              bool // an end that does not say when what came did
		messages, down, up float64
		meanwhile          func(l *thinLine)
	}{
		{name: "one", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 1, downs: 1, messages: 95, down: 34},
		{name: "eight", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 1, downs: 8, messages: 95, down: 34},
		{name: "eight, an upload", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 1, downs: 8, ups: 1, messages: 95, down: 33, up: 25},
		{name: "an upload", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 1, ups: 1, messages: 95, up: 34},
		{name: "two lanes", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 2, downs: 3, messages: 95, down: 34},
		{name: "two lanes, an upload", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 2, downs: 3, ups: 1, messages: 95, down: 33, up: 25},
		{name: "an older end", rate: 40, path: 230 * time.Millisecond, loss: 0.02, lanes: 1, downs: 3, older: true, messages: 95, down: 34},
		{name: "two megabits", rate: 250, path: 100 * time.Millisecond, lanes: 1, downs: 1, messages: 95, down: 235},
		{name: "a long path", rate: 100, path: 900 * time.Millisecond, loss: 0.01, lanes: 1, downs: 1, messages: 85, down: 72},
		{name: "a path that gets longer", rate: 100, path: 100 * time.Millisecond, loss: 0.01, lanes: 1, downs: 1, messages: 60, down: 55, meanwhile: func(l *thinLine) {
			// Something else fills the line's own buffer for a while, and takes half of it.
			time.Sleep(30 * time.Second)
			l.mu.Lock()
			l.delay[1], l.rate[1] = 1300*time.Millisecond, 50_000
			l.mu.Unlock()
			time.Sleep(40 * time.Second)
			l.mu.Lock()
			l.delay[1], l.rate[1] = 50*time.Millisecond, 100_000
			l.mu.Unlock()
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := &thinLine{rate: [2]float64{c.rate * 1000, c.rate * 1000}, delay: [2]time.Duration{c.path / 2, c.path / 2}, loss: c.loss, random: rand.New(rand.NewPCG(1, 7))}
				u := &thinUser{over: make(chan struct{})}
				for range c.lanes {
					a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
					u.lanes = append(u.lanes, streamsOver(t, a, b, u.serve))
					l.join(t, a, b, wayOptions{leaves: true, times: !c.older})
				}
				go u.chat()
				go u.opens()
				for i := range c.downs {
					go u.download(i)
				}
				for range c.ups {
					go u.upload()
				}
				if c.meanwhile != nil {
					go c.meanwhile(l)
				}
				const lasts = 100 * time.Second
				time.Sleep(lasts)
				down, up := float64(u.down.Load())/1000/lasts.Seconds(), float64(u.up.Load())/1000/lasts.Seconds()
				close(u.over)
				time.Sleep(8 * time.Second)
				u.mu.Lock()
				defer u.mu.Unlock()
				if s := share(u.messages, 3*time.Second); s < c.messages || len(u.messages) < 150 {
					t.Errorf("%.0f %% of %d messages were answered within 3 s", s, len(u.messages))
				}
				if s := share(u.fresh, 8*time.Second); s < min(c.messages, 90) || len(u.fresh) < 15 {
					t.Errorf("%.0f %% of %d new connections brought something within 8 s", s, len(u.fresh))
				}
				if down < c.down || up < c.up {
					t.Errorf("%.0f KB a second came, and %.0f went", down, up)
				}
			})
		})
	}
}

// A chat of before, in which little is said at a time, does not wait behind the first bytes of
// all the streams that a page begins with: these go before those that write on and on, as it
// does, but not each before it.
func TestAChatDoesNotWaitForNewStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := &thinLine{rate: [2]float64{40_000, 40_000}, delay: [2]time.Duration{115 * time.Millisecond, 115 * time.Millisecond}, random: rand.New(rand.NewPCG(1, 7))}
		u := &thinUser{over: make(chan struct{})}
		a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
		u.lanes = append(u.lanes, streamsOver(t, a, b, u.serve))
		l.join(t, a, b, wayOptions{leaves: true, times: true})
		go u.chat()
		time.Sleep(3 * time.Minute)
		for i := range 8 {
			go u.download(i)
		}
		u.mu.Lock()
		before := len(u.messages)
		u.mu.Unlock()
		time.Sleep(12 * time.Second)
		close(u.over)
		time.Sleep(8 * time.Second)
		u.mu.Lock()
		defer u.mu.Unlock()
		if longest := slices.Max(u.messages[before:]); longest > 2200*time.Millisecond {
			t.Errorf("beside eight downloads that begin at once a message was answered after %v", longest.Round(10*time.Millisecond))
		}
	})
}
