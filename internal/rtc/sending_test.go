// SPDX-License-Identifier: AGPL-3.0-or-later

package rtc

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pion/datachannel"
)

// wire is one end of a line between two programs, in the time of a test: what is written
// comes out at the other end late seconds after the line has carried it, at rate bytes a
// second, if it is not lost on the way and did not find too much waiting before it.
type wire struct {
	addr  *net.UDPAddr
	rate  float64
	late  time.Duration
	queue time.Duration // how long a packet waits at the most
	loss  float64
	rng   *rand.Rand
	other *wire

	mu     sync.Mutex
	free   time.Time // when the line has carried all that this end wrote
	stands func(time.Time) time.Time
	drops  func([]byte) bool // what is lost besides
	uneven time.Duration     // some take so much longer, at the most, and are overtaken
	coming []datagram
	news   chan struct{}
	ends   chan struct{}
	once   sync.Once
	sent   int
	full   int // that found too much before them
}

type datagram struct {
	of []byte
	at time.Time
}

// newWire is a line of its own there and back: the same rate, loss and queue each way.
func newWire(rate float64, rtt time.Duration, loss float64, queue time.Duration, seed uint64) (a, b *wire) {
	end := func(port int) *wire {
		return &wire{addr: &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: port}, rate: rate, late: rtt / 2, queue: queue, loss: loss,
			rng: rand.New(rand.NewPCG(seed, uint64(port))), news: make(chan struct{}, 1), ends: make(chan struct{})}
	}
	a, b = end(1), end(2)
	a.other, b.other = b, a
	return a, b
}

func (w *wire) loses(share float64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.loss = share
}

func (w *wire) Write(p []byte) (int, error) {
	w.mu.Lock()
	now := time.Now()
	if w.free.Before(now) {
		w.free = now
	}
	w.sent++
	if w.free.Sub(now) > w.queue {
		w.full++
		w.mu.Unlock()
		return len(p), nil
	}
	if w.stands != nil {
		w.free = w.stands(w.free)
	}
	w.free = w.free.Add(time.Duration(float64(len(p)+28) / w.rate * float64(time.Second)))
	at, lost := w.free.Add(w.late), w.rng.Float64() < w.loss || w.drops != nil && w.drops(p)
	if w.uneven > 0 && w.rng.IntN(10) == 0 {
		at = at.Add(time.Duration(w.rng.Int64N(int64(w.uneven))))
	}
	w.mu.Unlock()
	if lost {
		return len(p), nil
	}
	o := w.other
	o.mu.Lock()
	i := len(o.coming)
	for i > 0 && o.coming[i-1].at.After(at) {
		i--
	}
	o.coming = slices.Insert(o.coming, i, datagram{slices.Clone(p), at})
	o.mu.Unlock()
	select {
	case o.news <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (w *wire) Read(p []byte) (int, error) {
	for {
		w.mu.Lock()
		var wait <-chan time.Time
		if len(w.coming) > 0 {
			d := w.coming[0]
			in := time.Until(d.at)
			if in <= 0 {
				w.coming = w.coming[1:]
				w.mu.Unlock()
				return copy(p, d.of), nil
			}
			wait = time.After(in)
		}
		w.mu.Unlock()
		select {
		case <-wait:
		case <-w.news:
		case <-w.ends:
			return 0, net.ErrClosed
		}
	}
}

func (w *wire) WriteTo(p []byte, _ net.Addr) (int, error) { return w.Write(p) }
func (w *wire) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := w.Read(p)
	return n, w.other.addr, err
}
func (w *wire) LocalAddr() net.Addr              { return w.addr }
func (w *wire) RemoteAddr() net.Addr             { return w.other.addr }
func (w *wire) SetReadDeadline(time.Time) error  { return nil }
func (w *wire) SetWriteDeadline(time.Time) error { return nil }
func (w *wire) SetDeadline(time.Time) error      { return nil }
func (w *wire) Close() error {
	w.once.Do(func() { close(w.ends) })
	return nil
}

// overWire has a client and a server of this package speak over a line, which loses none of
// their packets until they are connected.
func overWire(t *testing.T, near, far *wire, handle func(net.Conn)) *Stream {
	t.Helper()
	cert, err := NewCertificate(365 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fp, _ := ParseFingerprint(Fingerprint(cert.Certificate[0]))
	creds := NewCredentials()
	ctx, cancel := context.WithCancel(context.Background())
	srv := &Server{Credentials: creds, Certificate: cert, Handle: func(_ context.Context, c net.Conn) { handle(c) }}
	loss := near.loss
	near.loses(0)
	far.loses(0)
	go srv.Serve(ctx, far)
	dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
	c, err := Dial(dctx, near, far.addr, Peer{Credentials: creds, Fingerprint: fp})
	dcancel()
	if err != nil {
		t.Fatal(err)
	}
	near.loses(loss)
	far.loses(loss)
	t.Cleanup(func() {
		c.Close()
		cancel()
		far.Close()
		near.Close()
	})
	return c
}

// A line that loses packets of itself is filled all the same: pion's own SCTP halved what
// it had under way for each, and took 6 to 11 s for a megabyte where two in a hundred are
// lost, 15 to 19 where five are, and 35 at ten.
func TestALineThatLosesPacketsIsFilled(t *testing.T) {
	const mbit10, slow = 10e6 / 8, 40e3
	for _, c := range []struct {
		name string
		rate float64
		rtt  time.Duration
		loss float64
		size int
		most time.Duration
	}{
		{"nothing lost", mbit10, 100 * time.Millisecond, 0, 1 << 20, 1500 * time.Millisecond},
		{"2 in 100", mbit10, 100 * time.Millisecond, .02, 1 << 20, 2 * time.Second},
		{"5 in 100", mbit10, 100 * time.Millisecond, .05, 1 << 20, 2500 * time.Millisecond},
		{"10 in 100", mbit10, 100 * time.Millisecond, .1, 1 << 20, 4 * time.Second},
		{"15 in 100", mbit10, 100 * time.Millisecond, .15, 1 << 20, 6 * time.Second},
		{"slow, nothing lost", slow, 230 * time.Millisecond, 0, 512 << 10, 16500 * time.Millisecond},
		{"slow, 2 in 100", slow, 230 * time.Millisecond, .02, 512 << 10, 17500 * time.Millisecond},
		{"60 Mbit/s, 1 in 200", 6 * mbit10, 60 * time.Millisecond, .005, 5 << 20, 1800 * time.Millisecond},
	} {
		for _, up := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, %s", c.name, map[bool]string{false: "down", true: "up"}[up]), func(t *testing.T) {
				t.Parallel()
				for seed := range uint64(6) {
					if c.size > 1<<20 && seed > 0 {
						break
					}
					synctest.Test(t, func(t *testing.T) {
						near, far := newWire(c.rate, c.rtt, c.loss, 200*time.Millisecond, seed)
						data := make([]byte, c.size)
						rng := rand.NewChaCha8([32]byte{byte(seed)})
						rng.Read(data)
						done := make(chan time.Time, 1)
						asked := make(chan struct{})
						takes := func(conn net.Conn) {
							got := make([]byte, c.size)
							if _, err := io.ReadFull(conn, got); err != nil {
								t.Error(err)
							} else if !bytes.Equal(got, data) {
								t.Error("what came is not what was sent")
							}
							done <- time.Now()
						}
						conn := overWire(t, near, far, func(conn net.Conn) {
							<-asked
							if up {
								takes(conn)
							} else {
								conn.Write(data)
							}
						})
						began := time.Now()
						close(asked)
						if up {
							go conn.Write(data)
						} else {
							go takes(conn)
						}
						took := (<-done).Sub(began)
						t.Logf("%d KB in %.2f s", c.size>>10, took.Seconds())
						if took > c.most {
							t.Errorf("%d KB took %v, more than %v", c.size>>10, took, c.most)
						}
					})
				}
			})
		}
	}
}

// The first word and its answer are soon there on a bad line too, each time. pion's own SCTP
// waited for a second, then two and four, for what was lost first.
func TestNothingWaitsLongOnABadLine(t *testing.T) {
	var took []time.Duration
	for seed := range uint64(200) {
		synctest.Test(t, func(t *testing.T) {
			near, far := newWire(10e6/8, 100*time.Millisecond, .1, 200*time.Millisecond, 1000+seed)
			const size = 64 << 10
			conn := overWire(t, near, far, func(conn net.Conn) {
				if _, err := io.ReadFull(conn, make([]byte, 8)); err == nil {
					conn.Write(make([]byte, size))
				}
			})
			began := time.Now()
			conn.Write(make([]byte, 8))
			if _, err := io.ReadFull(conn, make([]byte, size)); err != nil {
				t.Error(err)
			}
			took = append(took, time.Since(began))
		})
	}
	slices.Sort(took)
	t.Logf("64 KB in %v in the middle, 95 of 100 within %v, the worst %v", took[100].Round(time.Millisecond), took[190].Round(time.Millisecond), took[199].Round(time.Millisecond))
	if took[190] > 1200*time.Millisecond || took[199] > 2500*time.Millisecond {
		t.Errorf("95 of 100 within %v, the worst %v", took[190], took[199])
	}
}

// Of the two ends that make an association one is ready before the other, and the word of
// that may be lost: the other then let go of all that came until it had asked again, a second
// later. Who sends DATA has said as much.
func TestWhoSendsDataIsReady(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := newWire(10e6/8, 100*time.Millisecond, 0, 200*time.Millisecond, 1)
		near.drops = func(p []byte) bool { return p[sctpHeader] == 1 || p[sctpHeader] == chunkCookieAck } // INIT is 1
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		came := make(chan time.Time, 1)
		go func() {
			a, _, err := associate(ctx, far)
			if err != nil {
				t.Error(err)
				return
			}
			defer a.Close()
			dc, err := datachannel.Accept(a, &datachannel.Config{LoggerFactory: quiet})
			if err != nil {
				t.Error(err)
				return
			}
			dc.Read(make([]byte, 100))
			came <- time.Now()
		}()
		a, _, err := associate(ctx, near)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		began := time.Now()
		dc, err := datachannel.Dial(a, 0, &datachannel.Config{ChannelType: datachannel.ChannelTypeReliable, Label: "data", LoggerFactory: quiet})
		if err != nil {
			t.Fatal(err)
		}
		dc.Write([]byte("a word"))
		select {
		case at := <-came:
			if took := at.Sub(began); took > 100*time.Millisecond {
				t.Errorf("a word came after %v on a line of 50 ms", took)
			}
		case <-ctx.Done():
			t.Error("no word came")
		}
	})
}

// What is written waits no longer than it has to, for what comes after it in the same
// stream may be a word of someone's: little is taken on before it can leave, and messages
// are as large as the line is quick.
func TestLittleWaitsToLeave(t *testing.T) {
	for _, c := range []struct {
		name      string
		rate      float64
		rtt       time.Duration
		loss      float64
		mid, most time.Duration // of the time between writing and reading, in the middle and for 95 of 100
		long      time.Duration // it is looked at
	}{
		{"10 Mbit/s", 10e6 / 8, 100 * time.Millisecond, 0, 150 * time.Millisecond, 300 * time.Millisecond, 8 * time.Second},
		{"10 Mbit/s, 2 in 100 lost", 10e6 / 8, 100 * time.Millisecond, .02, 260 * time.Millisecond, 400 * time.Millisecond, 8 * time.Second},
		{"40 KB/s", 40e3, 230 * time.Millisecond, 0, 400 * time.Millisecond, 600 * time.Millisecond, 40 * time.Second},
		{"40 KB/s, 2 in 100 lost", 40e3, 230 * time.Millisecond, .02, 450 * time.Millisecond, time.Second, 40 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				near, far := newWire(c.rate, c.rtt, c.loss, 400*time.Millisecond, 1)
				over := make(chan struct{})
				conn := overWire(t, near, far, func(conn net.Conn) {
					b := make([]byte, 1000)
					for {
						select {
						case <-over:
							return
						default:
						}
						binary.BigEndian.PutUint64(b, uint64(time.Now().UnixNano()))
						if _, err := conn.Write(b); err != nil {
							return
						}
					}
				})
				var took []time.Duration
				b := make([]byte, 1000)
				for began := time.Now(); time.Since(began) < 4*time.Second+c.long; {
					if _, err := io.ReadFull(conn, b); err != nil {
						t.Fatal(err)
					}
					if time.Since(began) > 4*time.Second { // once the line is known
						took = append(took, time.Since(time.Unix(0, int64(binary.BigEndian.Uint64(b)))))
					}
				}
				close(over)
				slices.Sort(took)
				mid, most := took[len(took)/2], took[len(took)*95/100]
				t.Logf("%d of a kilobyte: %v in the middle, 95 of 100 within %v", len(took), mid.Round(time.Millisecond), most.Round(time.Millisecond))
				if mid > c.mid || most > c.most {
					t.Errorf("%v in the middle and %v for 95 of 100, more than %v and %v", mid, most, c.mid, c.most)
				}
			})
		})
	}
}

// A line that stands still for a while goes on at once after it, and nothing is lost.
func TestALineThatStandsStill(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := newWire(10e6/8, 100*time.Millisecond, .02, 200*time.Millisecond, 1)
		start := time.Now()
		stands := func(at time.Time) time.Time { // of each 6 s the last 2
			if in := at.Sub(start) % (6 * time.Second); in > 4*time.Second {
				return at.Add(6*time.Second - in)
			}
			return at
		}
		near.stands, far.stands = stands, stands
		data := make([]byte, 12<<20)
		rand.NewChaCha8([32]byte{}).Read(data)
		conn := overWire(t, near, far, func(conn net.Conn) { conn.Write(data) })
		began := time.Now()
		got := make([]byte, len(data))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		took := time.Since(began)
		t.Logf("12 MB in %v", took.Round(10*time.Millisecond))
		if !bytes.Equal(got, data) {
			t.Error("what came is not what was sent")
		}
		// The line carries it in 11 s, and is there for two thirds of the time.
		if took > 21*time.Second {
			t.Errorf("12 MB took %v", took)
		}
	})
}

// Both ends say much at once, in pieces of any size and with pauses, over a line that loses
// packets, has some overtake others, and stands still now and then: each hears what the
// other said.
func TestBothEndsAtOnce(t *testing.T) {
	for seed := range uint64(12) {
		synctest.Test(t, func(t *testing.T) {
			near, far := newWire(10e6/8, 60*time.Millisecond, .03*float64(seed%4), 200*time.Millisecond, seed)
			near.uneven, far.uneven = 40*time.Millisecond, 40*time.Millisecond
			start := time.Now()
			stands := func(at time.Time) time.Time { // of each 5 s the last
				if in := at.Sub(start) % (5 * time.Second); in > 4*time.Second {
					return at.Add(5*time.Second - in)
				}
				return at
			}
			if seed%3 == 0 {
				near.stands, far.stands = stands, stands
			}
			said := func(who uint64) []byte {
				b := make([]byte, 1<<20)
				rand.NewChaCha8([32]byte{byte(seed), byte(who)}).Read(b)
				return b
			}
			talk := func(conn net.Conn, who uint64) error {
				heard := make(chan error, 1)
				go func() {
					got := make([]byte, 1<<20)
					_, err := io.ReadFull(conn, got)
					if err == nil && !bytes.Equal(got, said(3-who)) {
						err = errors.New("what came is not what was said")
					}
					heard <- err
				}()
				rng := rand.New(rand.NewPCG(seed, who))
				for b := said(who); len(b) > 0; {
					n := min(len(b), 1+rng.IntN(1<<rng.IntN(17)))
					if _, err := conn.Write(b[:n]); err != nil {
						return err
					}
					if b = b[n:]; rng.IntN(200) == 0 {
						time.Sleep(time.Duration(rng.IntN(700)) * time.Millisecond)
					}
				}
				return <-heard
			}
			there := make(chan error, 1)
			conn := overWire(t, near, far, func(conn net.Conn) { there <- talk(conn, 2) })
			if err := talk(conn, 1); err != nil {
				t.Error("the client:", err)
			}
			if err := <-there; err != nil {
				t.Error("the server:", err)
			}
		})
	}
}

// --- a far end by hand ---

// farEnd takes DATA as a browser's SCTP does, and says so.
type farEnd struct {
	net.Conn
	blocks int // of a SACK at the most, as a browser's says no more of them than 20
	room   int // what it takes before it is read

	mu      sync.Mutex
	first   uint32
	upTo    uint32
	some    bool
	have    map[uint32]int // users' bytes, of those after upTo
	taken   int            // users' bytes, in order
	lone    int
	packets int
	twice   int
	sacks   int
	drops   func(tsn uint32) bool
}

func (f *farEnd) run() {
	b := make([]byte, 2048)
	for {
		n, err := f.Conn.Read(b)
		if err != nil {
			return
		}
		f.mu.Lock()
		f.packets++
		now, gap, again := false, false, false
		chunksOf(b[:n], func(c []byte) {
			user, ok := isData(c)
			if !ok {
				return
			}
			tsn := binary.BigEndian.Uint32(c[4:])
			if !f.some {
				f.some, f.upTo, f.first = true, tsn-1, tsn
			}
			now = now || c[1]&flagNow != 0
			if f.drops != nil && f.drops(tsn) {
				return
			}
			if _, there := f.have[tsn]; there || !before(f.upTo, tsn) {
				now, again = true, true
				return
			}
			f.have[tsn] = user
		})
		for {
			user, ok := f.have[f.upTo+1]
			if !ok {
				break
			}
			f.upTo++
			f.taken += user
			delete(f.have, f.upTo)
		}
		if again {
			f.twice++
		}
		gap = len(f.have) > 0
		f.lone++
		if now || gap || f.lone >= 2 {
			f.sack()
		}
		f.mu.Unlock()
	}
}

// sack says what came. Under mu.
func (f *farEnd) sack() {
	f.lone = 0
	f.sacks++
	queued := 0
	var gaps []byte
	tsns := make([]uint32, 0, len(f.have))
	for tsn, user := range f.have {
		tsns = append(tsns, tsn-f.upTo)
		queued += user
	}
	slices.Sort(tsns)
	for i := 0; i < len(tsns) && len(gaps) < 4*f.blocks; {
		j := i
		for j+1 < len(tsns) && tsns[j+1] == tsns[j]+1 {
			j++
		}
		gaps = binary.BigEndian.AppendUint16(gaps, uint16(tsns[i]))
		gaps = binary.BigEndian.AppendUint16(gaps, uint16(tsns[j]))
		i = j + 1
	}
	f.Conn.Write(packet([8]byte{1: 2, 3: 1, 7: 9}, sackOf(f.upTo, max(0, f.room-queued), gaps)))
}

func sackOf(upTo uint32, room int, gaps []byte) []byte {
	c := make([]byte, 16, 16+len(gaps))
	c[0] = chunkSACK
	binary.BigEndian.PutUint16(c[2:], uint16(16+len(gaps)))
	binary.BigEndian.PutUint32(c[4:], upTo)
	binary.BigEndian.PutUint32(c[8:], uint32(room))
	binary.BigEndian.PutUint16(c[12:], uint16(len(gaps)/4))
	return append(c, gaps...)
}

// dataOf is a packet as SCTP gives it, of one chunk.
func dataOf(tsn uint32, user int) []byte {
	c := make([]byte, dataHeader+user)
	c[1] = 3 // a message of its own
	binary.BigEndian.PutUint16(c[2:], uint16(len(c)))
	binary.BigEndian.PutUint32(c[4:], tsn)
	for len(c)%4 != 0 {
		c = append(c, 0)
	}
	return packet([8]byte{1: 1, 3: 2, 7: 7}, c)
}

// gives has SCTP give n packets to s, and reads what SCTP is told.
func gives(t *testing.T, s *sending, first uint32, n, user int) (told func() uint32) {
	t.Helper()
	var mu sync.Mutex
	var upTo uint32
	go func() {
		b := make([]byte, 2048)
		for {
			n, err := s.Read(b)
			if err != nil {
				return
			}
			chunksOf(b[:n], func(c []byte) {
				if c[0] == chunkSACK {
					mu.Lock()
					upTo = binary.BigEndian.Uint32(c[4:])
					mu.Unlock()
				}
			})
		}
	}()
	go func() {
		for i := range n {
			for {
				m, soon := s.room(0)
				if m > 0 {
					break
				}
				select {
				case <-soon:
				case <-s.closed:
					return
				}
			}
			p := dataOf(first+uint32(i), user)
			s.Write(p)
			if i%7 == 0 {
				s.Write(p) // again, as SCTP's own timers would have it
			}
		}
	}()
	return func() uint32 {
		mu.Lock()
		defer mu.Unlock()
		return upTo
	}
}

// What a browser's SCTP says of what came is less than there is to say: of the gaps, no more
// than the first twenty. And the numbers begin anywhere, and go on from 0 after the last.
func TestWhatTheFarEndSays(t *testing.T) {
	for _, c := range []struct {
		name   string
		loss   float64
		blocks int
		user   int
		first  uint32
		most   time.Duration
	}{
		{"all gaps", .15, 300, payload, 1, 6 * time.Second},
		{"twenty gaps", .15, 20, payload, 1, 7 * time.Second},
		{"one gap", .05, 1, payload, 1, 9 * time.Second},
		{"numbers that begin again", .05, 20, payload, 0xffffff00, 4 * time.Second},
		{"small ones", .05, 20, 100, 1, 4 * time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				near, far := newWire(10e6/8, 100*time.Millisecond, c.loss, 200*time.Millisecond, 1)
				f := &farEnd{Conn: far, blocks: c.blocks, room: 5 << 20, have: map[uint32]int{}}
				go f.run()
				s := newSending(near)
				defer far.Close()
				defer s.Close()
				n := 2 << 20 / c.user
				told := gives(t, s, c.first, n, c.user)
				began := time.Now()
				for time.Since(began) < time.Minute {
					time.Sleep(10 * time.Millisecond)
					f.mu.Lock()
					over := f.taken == n*c.user
					f.mu.Unlock()
					if over {
						break
					}
				}
				took := time.Since(began)
				time.Sleep(3 * time.Second)
				f.mu.Lock()
				defer f.mu.Unlock()
				s.mu.Lock()
				defer s.mu.Unlock()
				t.Logf("2 MB in %v, %d packets, %d came twice, %d acknowledgements", took.Round(10*time.Millisecond), s.number, f.twice, f.sacks)
				if f.taken != n*c.user || took > c.most {
					t.Errorf("%d of %d bytes came in %v", f.taken, n*c.user, took)
				}
				if last := c.first + uint32(n) - 1; told() != last || f.upTo != last {
					t.Errorf("SCTP was told of %d, and %d came, of %d", told(), f.upTo, last)
				}
				if s.under != 0 || s.out != 0 || s.waits != 0 || len(s.pieces) != 0 || s.fresh != 0 {
					t.Errorf("once all is there: %d under way, %d not there, %d wait, %d pieces, %d", s.under, s.out, s.waits, len(s.pieces), s.fresh)
				}
				// What was sent again for nothing: an acknowledgement that is lost is no lost packet.
				if c.blocks > 1 && f.twice > f.packets/20 {
					t.Errorf("%d of %d packets came twice", f.twice, f.packets)
				}
			})
		})
	}
}

// A far end that takes no more is not sent more, but for one packet now and then until it
// says that it does.
func TestTheFarEndTakesNoMore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := newWire(10e6/8, 100*time.Millisecond, 0, 200*time.Millisecond, 1)
		f := &farEnd{Conn: far, blocks: 20, room: 64 << 10, have: map[uint32]int{}}
		closed := true
		f.drops = func(tsn uint32) bool { return closed && tsn >= 60 }
		go f.run()
		s := newSending(near)
		defer far.Close()
		defer s.Close()
		// After 59 packets it is full: it says so, and lets go of what comes all the same.
		go func() {
			for {
				time.Sleep(time.Millisecond)
				f.mu.Lock()
				if f.some && f.upTo >= 59 {
					f.room = 0
					f.sack()
					f.mu.Unlock()
					return
				}
				f.mu.Unlock()
			}
		}()
		gives(t, s, 1, 400, payload)
		time.Sleep(3 * time.Second)
		f.mu.Lock()
		before := f.packets
		f.mu.Unlock()
		time.Sleep(20 * time.Second)
		f.mu.Lock()
		went := f.packets - before
		closed, f.room = false, 1<<20
		f.sack()
		f.mu.Unlock()
		t.Logf("%d packets in 20 s while it takes none", went)
		if went < 5 || went > 60 {
			t.Errorf("%d packets went in 20 s to a far end that takes none", went)
		}
		time.Sleep(3 * time.Second)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.upTo != 400 {
			t.Errorf("%d of 400 came once it did take them", f.upTo)
		}
	})
}

// A far end may let go of what it said it had, for want of room, as long as something
// before it is missing: then it is sent again.
func TestWhatTheFarEndLetsGoOf(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := newWire(10e6/8, 100*time.Millisecond, 0, 200*time.Millisecond, 1)
		f := &farEnd{Conn: far, blocks: 20, room: 1 << 20, have: map[uint32]int{}}
		missing := 3
		f.drops = func(tsn uint32) bool {
			if tsn == 20 && missing > 0 {
				missing--
				return true
			}
			return false
		}
		go f.run()
		s := newSending(near)
		defer far.Close()
		defer s.Close()
		gives(t, s, 1, 100, payload)
		for range 1000 {
			time.Sleep(time.Millisecond)
			f.mu.Lock()
			if _, ok := f.have[25]; ok && len(f.have) > 12 {
				for tsn := uint32(25); tsn < 30; tsn++ {
					delete(f.have, tsn)
				}
				f.sack()
				f.mu.Unlock()
				break
			}
			f.mu.Unlock()
		}
		time.Sleep(5 * time.Second)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.upTo != 100 {
			t.Errorf("%d of 100 came", f.upTo)
		}
	})
}

// An acknowledgement that was overtaken by a later one, one of what never left, and packets
// that are none change nothing and stop nothing.
func TestWhatIsNoAcknowledgement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := newWire(10e6/8, 100*time.Millisecond, 0, 200*time.Millisecond, 1)
		s := newSending(near)
		defer far.Close()
		defer s.Close()
		s.Write(dataOf(7, 800))
		s.Write(dataOf(8, 800))
		time.Sleep(10 * time.Millisecond)
		head := [8]byte{1: 2, 3: 1, 7: 9}
		for _, c := range [][]byte{
			sackOf(5, 1<<20, nil), sackOf(9, 1<<20, nil), sackOf(1<<31+6, 1<<20, nil), sackOf(6, 1<<20, []byte{0, 5, 0, 9}),
			sackOf(6, 1<<20, []byte{0, 9, 0, 2}), sackOf(6, 1<<20, []byte{0, 0, 0, 0}),
			{chunkSACK, 0, 0, 16, 0, 0, 0, 8, 0, 1, 0, 0, 0, 9, 0, 0}, // says that it has nine gaps, and has none
			{chunkSACK, 0, 0, 8, 0, 0, 0, 8},
		} {
			if rest := s.heard(packet(head, c)); rest != nil {
				t.Errorf("of %x SCTP is given %x", c, rest)
			}
			if s.under == 0 || len(s.pieces) != 2 || s.out != 1600 {
				t.Fatalf("after %x: %d under way, %d pieces, %d not there", c, s.under, len(s.pieces), s.out)
			}
		}
		rng := rand.New(rand.NewPCG(1, 2))
		for range 20000 {
			b := make([]byte, rng.IntN(60))
			for i := range b {
				b[i] = byte(rng.IntN(256))
			}
			if len(b) > 16 && rng.IntN(2) == 0 {
				b[12], b[14], b[15] = chunkSACK, 0, byte(rng.IntN(len(b)))
			}
			s.heard(b)
		}
		if len(s.pieces) != 2 && len(s.pieces) != 1 && len(s.pieces) != 0 {
			t.Errorf("%d pieces", len(s.pieces))
		}
		// Beside what is for SCTP an acknowledgement is taken out, and the rest is a packet as before.
		beat := []byte{4, 0, 0, 8, 1, 2, 3, 4}
		rest := s.heard(packet(head, sackOf(8, 1<<20, nil), beat))
		if want := packet(head, beat); !bytes.Equal(rest, want) {
			t.Errorf("SCTP is given %x, want %x", rest, want)
		}
		if s.under != 0 || len(s.pieces) != 0 || s.out != 0 {
			t.Errorf("once both came: %d under way, %d pieces, %d not there", s.under, len(s.pieces), s.out)
		}
	})
}

// A connection that ends is told to SCTP with its reason, and nothing goes on after it.
func TestAnEndIsTold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		near, far := newWire(10e6/8, 100*time.Millisecond, 0, 200*time.Millisecond, 1)
		s := newSending(near)
		s.Write(dataOf(1, 100))
		time.Sleep(time.Millisecond)
		if _, err := s.Read(make([]byte, 100)); err != nil { // that it arrived
			t.Fatal(err)
		}
		near.Close()
		if _, err := s.Read(make([]byte, 100)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("read: %v", err)
		}
		if _, err := s.Write(dataOf(2, 100)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("written: %v", err)
		}
		s.Close()
		far.Close()
	})
}
