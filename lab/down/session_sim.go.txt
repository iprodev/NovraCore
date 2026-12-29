// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// simLine is a line in time that is not real: so many bytes a second each way, whatever
// goes over it, a path of delay each way, and some of the packets lost.
type simLine struct {
	mu    sync.Mutex
	rate  [2]float64 // 0 up, from the client; 1 down
	free  [2]time.Time
	delay [2]time.Duration
	loss  float64
	rnd   *rand.Rand
	stuck time.Time // nothing goes before it
}

const simPacket = 1400

// send says when what goes now has come; and has it take its time on the line.
func (l *simLine) send(dir, n int) (gone, comes time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.free[dir].Before(now) {
		l.free[dir] = now
	}
	if l.free[dir].Before(l.stuck) {
		l.free[dir] = l.stuck
	}
	took := time.Duration(float64(n+60) / l.rate[dir] * 1e9)
	l.free[dir] = l.free[dir].Add(took)
	gone = l.free[dir]
	comes = gone.Add(l.delay[dir])
	for l.rnd.Float64() < l.loss {
		// It is sent again a round trip after, and takes the line once more.
		l.free[dir] = l.free[dir].Add(took)
		comes = comes.Add(l.delay[0] + l.delay[1] + 10*time.Millisecond)
	}
	return gone, comes
}

type simPiece struct {
	b  []byte
	at time.Time
}

// simPipe is one direction of a connection over it, as TCP's: in order, and what is written
// waits in the system's buffer.
type simPipe struct {
	l     *simLine
	dir   int
	given chan []byte
	going chan simPiece
	over  chan struct{}
	once  sync.Once
	left  []byte
}

func newSimPipe(l *simLine, dir int) *simPipe {
	p := &simPipe{l: l, dir: dir, given: make(chan []byte, 512<<10/simPacket), going: make(chan simPiece, 1<<14), over: make(chan struct{})}
	go func() {
		var last time.Time
		for {
			select {
			case b := <-p.given:
				gone, at := l.send(dir, len(b))
				if at.Before(last) {
					at = last
				}
				last = at
				if d := time.Until(gone); d > 0 {
					t := time.NewTimer(d)
					select {
					case <-t.C:
					case <-p.over:
						t.Stop()
						return
					}
				}
				select {
				case p.going <- simPiece{b, at}:
				case <-p.over:
					return
				}
			case <-p.over:
				return
			}
		}
	}()
	return p
}

func (p *simPipe) Write(b []byte) (int, error) {
	for n := 0; n < len(b); {
		k := min(len(b)-n, simPacket)
		select {
		case p.given <- slices.Clone(b[n : n+k]):
			n += k
		case <-p.over:
			return n, io.ErrClosedPipe
		}
	}
	return len(b), nil
}

func (p *simPipe) Read(b []byte) (int, error) {
	for len(p.left) == 0 {
		select {
		case s := <-p.going:
			if d := time.Until(s.at); d > 0 {
				t := time.NewTimer(d)
				select {
				case <-t.C:
				case <-p.over:
					t.Stop()
					return 0, io.EOF
				}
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

func (p *simPipe) close() { p.once.Do(func() { close(p.over) }) }

type simConn struct{ in, out *simPipe }

func (c simConn) Read(b []byte) (int, error)  { return c.in.Read(b) }
func (c simConn) Write(b []byte) (int, error) { return c.out.Write(b) }
func (c simConn) Close() error                { c.in.close(); c.out.close(); return nil }

// way joins the two ends by a connection over the line.
func (l *simLine) way(t *testing.T, client, server *durable) (a, b *way) {
	up, down := newSimPipe(l, 0), newSimPipe(l, 1)
	hasA, hasB := client.hasReceived(), server.hasReceived()
	a, err := client.attachWay(simConn{down, up}, hasB, simOptions)
	if err != nil {
		t.Fatal(err)
	}
	if b, err = server.attachWay(simConn{up, down}, hasA, simOptions); err != nil {
		t.Fatal(err)
	}
	return a, b
}

var simOptions = wayOptions{leaves: true, times: os.Getenv("SIMFAR") != "0"}

// simUser is someone who downloads and uploads, sends a message every half second, and opens
// connections, over one session after another of lanes.
type simUser struct {
	lanes    []func() net.Conn
	began    time.Time
	mu       sync.Mutex
	messages []float64 // how long each took, in seconds; -1 for none yet
	fresh    []float64
	down, up []atomic.Int64
	over     chan struct{}
}

func (u *simUser) lane(i int) net.Conn { return u.lanes[i%len(u.lanes)]() }

// simServe is the far end of a stream.
func (u *simUser) serve(s net.Conn) {
	var kind [2]byte
	if _, err := io.ReadFull(s, kind[:]); err != nil {
		return
	}
	switch kind[0] {
	case 'd':
		for b := make([]byte, 32<<10); ; {
			if _, err := s.Write(b); err != nil {
				return
			}
		}
	case 'u':
		for b := make([]byte, 32<<10); ; {
			n, err := s.Read(b)
			u.up[kind[1]].Add(int64(n))
			if err != nil {
				return
			}
		}
	default:
		for {
			var h [4]byte // how much is asked, and how much is answered
			if _, err := io.ReadFull(s, h[:]); err != nil {
				return
			}
			if _, err := io.CopyN(io.Discard, s, int64(binary.BigEndian.Uint16(h[:]))); err != nil {
				return
			}
			if _, err := s.Write(make([]byte, binary.BigEndian.Uint16(h[2:]))); err != nil {
				return
			}
		}
	}
}

// asks sends n bytes on s and waits for m.
func (u *simUser) asks(s net.Conn, n, m int) error {
	b := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, uint16(n)), uint16(m))
	if _, err := s.Write(append(b, make([]byte, n)...)); err != nil {
		return err
	}
	_, err := io.ReadFull(s, make([]byte, m))
	return err
}

func (u *simUser) isOver() bool {
	select {
	case <-u.over:
		return true
	default:
		return false
	}
}

// sleeps waits so long, and reports whether it is not over yet.
func (u *simUser) sleeps(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-u.over:
		return false
	}
}

func (u *simUser) download(i int) {
	s := u.lane(i)
	s.Write([]byte{'d', byte(i)})
	b := make([]byte, 32<<10)
	for {
		n, err := s.Read(b)
		u.down[i].Add(int64(n))
		if err != nil {
			return
		}
	}
}

func (u *simUser) upload(i int) {
	s := u.lane(i)
	s.Write([]byte{'u', byte(i)})
	for b := make([]byte, 32<<10); ; {
		if _, err := s.Write(b); err != nil {
			return
		}
	}
}

// timed keeps in to how long fn takes, and that it is under way until then.
func (u *simUser) timed(to *[]float64, fn func() error) {
	u.mu.Lock()
	i := len(*to)
	*to = append(*to, -1)
	u.mu.Unlock()
	at := time.Now()
	if fn() == nil {
		u.mu.Lock()
		(*to)[i] = time.Since(at).Seconds()
		u.mu.Unlock()
	}
}

func (u *simUser) chat() {
	// Each waits for its answer beside the ones after it.
	s := u.lane(0)
	s.Write([]byte{'m', 0})
	var mu sync.Mutex
	var sent []int
	at := map[int]time.Time{}
	go func() {
		for {
			if _, err := io.ReadFull(s, make([]byte, 64)); err != nil {
				return
			}
			mu.Lock()
			i := sent[0]
			sent = sent[1:]
			took := time.Since(at[i]).Seconds()
			mu.Unlock()
			u.mu.Lock()
			u.messages[i] = took
			u.mu.Unlock()
		}
	}()
	for !u.isOver() {
		u.mu.Lock()
		i := len(u.messages)
		u.messages = append(u.messages, -1)
		u.mu.Unlock()
		mu.Lock()
		sent = append(sent, i)
		at[i] = time.Now()
		mu.Unlock()
		b := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, 64), 64)
		if _, err := s.Write(append(b, make([]byte, 64)...)); err != nil {
			return
		}
		u.sleeps(500 * time.Millisecond)
	}
}

func (u *simUser) opens() {
	for n := 1; !u.isOver(); n++ {
		go u.timed(&u.fresh, func() error {
			s := u.lane(n)
			defer s.Close()
			s.Write([]byte{'t', 0})
			for _, a := range [][2]int{{20, 2}, {520, 3200}, {300, 1000}} {
				if err := u.asks(s, a[0], a[1]); err != nil {
					return err
				}
			}
			return nil
		})
		u.sleeps(5 * time.Second)
	}
}

// simCase is one run.
type simCase struct {
	name            string
	up, down        float64 // KB a second
	rtt             time.Duration
	loss            float64
	downs, ups      int
	lanes           int
	upFrom, downsAt time.Duration
	lasts           time.Duration
	during          func(l *simLine, client, server []*durable)
	seed            uint64
	trace           bool
}

func simQ(v []float64, q float64) float64 {
	v = slices.Clone(v)
	for i := range v {
		if v[i] < 0 {
			v[i] = 999
		}
	}
	slices.Sort(v)
	if len(v) == 0 {
		return 0
	}
	return v[min(int(q*float64(len(v))), len(v)-1)]
}

type simResult struct {
	msg3, msgMid, msg95, fresh8, freshMid, fresh95, down, up float64
	each                                                     []int
	lows                                                     [2]int
}

func simRun(t *testing.T, c simCase) (r simResult) {
	synctest.Test(t, func(t *testing.T) {
		c.lanes, c.lasts = max(c.lanes, 1), max(c.lasts, 100*time.Second)
		l := &simLine{rate: [2]float64{c.up * 1000, c.down * 1000}, delay: [2]time.Duration{c.rtt / 2, c.rtt / 2}, loss: c.loss, rnd: rand.New(rand.NewPCG(c.seed, 7))}
		u := &simUser{began: time.Now(), over: make(chan struct{}), down: make([]atomic.Int64, max(c.downs, 1)), up: make([]atomic.Int64, max(c.ups, 1))}
		var clients, servers []*durable
		for range c.lanes {
			a, b := newDurable(clientDurable, nil), newDurable(serverDurable, nil)
			u.lanes = append(u.lanes, streamsOver(t, a, b, u.serve))
			clients, servers = append(clients, a), append(servers, b)
			l.way(t, a, b)
		}
		time.Sleep(300 * time.Millisecond)
		go u.chat()
		go u.opens()
		for i := range c.ups {
			go func() {
				if u.sleeps(c.upFrom) {
					u.upload(i)
				}
			}()
		}
		time.Sleep(c.downsAt)
		for i := range c.downs {
			go u.download(i)
		}
		if c.during != nil {
			go c.during(l, clients, servers)
		}
		if c.trace {
			go func() {
				var d0, u0 int64
				for range int(c.lasts / time.Second) {
					time.Sleep(time.Second)
					var d, up int64
					for i := range u.down {
						d += u.down[i].Load()
					}
					for i := range u.up {
						up += u.up[i].Load()
					}
					s := fmt.Sprintf("%5.0f down %5d up %5d KB", time.Since(u.began).Seconds(), (d-d0)/1000, (up-u0)/1000)
					d0, u0 = d, up
					for i := range servers {
						for _, e := range []*durable{servers[i], clients[i]} {
							e.mu.Lock()
							if p := e.primary; p != nil {
								rate, _ := p.flow.rate()
								s += fmt.Sprintf(" | rate %6.1f under %4d room %4d took %4d queued %4d low %v queue %d", rate/1000, p.flow.under/1000, e.roomOn(p, time.Now())/1000, p.flow.took.Milliseconds(), p.flow.queued.Milliseconds(), p.flow.low, len(e.queue))
							}
							e.mu.Unlock()
						}
					}
					fmt.Println(s)
				}
			}()
		}
		time.Sleep(c.lasts)
		close(u.over)
		secs := time.Since(u.began).Seconds()
		time.Sleep(3 * time.Second)
		u.mu.Lock()
		defer u.mu.Unlock()
		in := func(v []float64, k float64) float64 {
			n := 0
			for _, x := range v {
				if x >= 0 && x <= k {
					n++
				}
			}
			return 100 * float64(n) / float64(max(len(v), 1))
		}
		for i, ends := range [][]*durable{clients, servers} {
			for _, e := range ends {
				e.mu.Lock()
				if e.primary != nil {
					r.lows[i]++
				}
				e.mu.Unlock()
			}
		}
		r.msg3, r.msgMid, r.msg95 = in(u.messages, 3), simQ(u.messages, .5), simQ(u.messages, .95)
		r.fresh8, r.freshMid, r.fresh95 = in(u.fresh, 8), simQ(u.fresh, .5), simQ(u.fresh, .95)
		for i := range u.down {
			r.down += float64(u.down[i].Load()) / 1000 / secs
			r.each = append(r.each, int(u.down[i].Load()/1000))
		}
		for i := range u.up {
			r.up += float64(u.up[i].Load()) / 1000 / secs
		}
	})
	return r
}

func (r simResult) String() string {
	return fmt.Sprintf("messages %5.1f %% <3 s, mid %5.2f, 95 %% %6.2f | fresh %5.1f %% <8 s, mid %5.2f, 95 %% %6.2f | down %6.1f up %6.1f KB/s lows %v each %v", r.msg3, r.msgMid, r.msg95, r.fresh8, r.freshMid, r.fresh95, r.down, r.up, r.lows, r.each)
}

func TestSimAll(t *testing.T) {
	if os.Getenv("SIM") == "" {
		t.Skip("by hand")
	}
	seeds, _ := strconv.Atoi(os.Getenv("SIM"))
	for _, c := range simCases {
		for s := range max(seeds, 1) {
			c.seed = uint64(s + 1)
			c.trace = os.Getenv("SIMTRACE") == c.name
			if o := os.Getenv("SIMONLY"); o != "" && o != c.name {
				continue
			}
			at := time.Now()
			r := simRun(t, c)
			fmt.Printf("%-14s %v (%.1f s)\n", c.name, r, time.Since(at).Seconds())
		}
	}
}

var simCases = []simCase{
	{name: "one", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 1},
	{name: "three", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 3},
	{name: "eight", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 8},
	{name: "one-up", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 1, ups: 1},
	{name: "three-up", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 3, ups: 1},
	{name: "eight-up", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 8, ups: 1},
	{name: "up-later", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 1, ups: 1, upFrom: 30 * time.Second},
	{name: "two-lanes", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 3, lanes: 2},
	{name: "two-lanes-up", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, downs: 3, ups: 1, lanes: 2},
	{name: "clean-up", up: 40, down: 40, rtt: 230 * time.Millisecond, downs: 1, ups: 1},
	{name: "slow2", up: 250, down: 250, rtt: 100 * time.Millisecond, downs: 1},
	{name: "far", up: 100, down: 100, rtt: 900 * time.Millisecond, loss: 0.01, downs: 1},
	{name: "far-up", up: 100, down: 100, rtt: 900 * time.Millisecond, loss: 0.01, downs: 1, ups: 1},
	{name: "upload", up: 40, down: 40, rtt: 230 * time.Millisecond, loss: 0.02, ups: 1},
	{name: "far-upload", up: 100, down: 100, rtt: 900 * time.Millisecond, loss: 0.01, ups: 1},
	{name: "slow-upload", up: 90, down: 1500, rtt: 100 * time.Millisecond, loss: 0.002, ups: 1},
	{name: "quick", up: 2500, down: 7500, rtt: 60 * time.Millisecond, loss: 0.0002, downs: 1, lasts: 30 * time.Second},
	{name: "grows-far", up: 100, down: 100, rtt: 230 * time.Millisecond, loss: 0.01, downs: 1, during: func(l *simLine, _, _ []*durable) {
		time.Sleep(40 * time.Second)
		l.mu.Lock()
		l.delay = [2]time.Duration{1100 * time.Millisecond, 1100 * time.Millisecond}
		l.mu.Unlock()
	}},
	{name: "others", up: 100, down: 100, rtt: 100 * time.Millisecond, loss: 0.01, downs: 1, during: func(l *simLine, _, _ []*durable) {
		// Something else fills the line's own buffer, and takes half of it.
		time.Sleep(30 * time.Second)
		l.mu.Lock()
		l.delay[1], l.rate[1] = 1300*time.Millisecond, 50000
		l.mu.Unlock()
		time.Sleep(40 * time.Second)
		l.mu.Lock()
		l.delay[1], l.rate[1] = 50*time.Millisecond, 100000
		l.mu.Unlock()
	}},
	{name: "slows", up: 1000, down: 1000, rtt: 100 * time.Millisecond, loss: 0.001, downs: 2, during: func(l *simLine, _, _ []*durable) {
		time.Sleep(40 * time.Second)
		l.mu.Lock()
		l.rate = [2]float64{40000, 40000}
		l.mu.Unlock()
	}},
}
