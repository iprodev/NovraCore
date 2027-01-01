// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/iprodev/novracore/internal/transport"
)

// fakeResolver answers queries after delay; while silent is set it
// answers nothing. With forge set it first sends a response with the wrong
// ID from the same address.
type fakeResolver struct {
	conn   *net.UDPConn
	delay  time.Duration
	silent atomic.Bool
	forge  atomic.Bool
	seen   atomic.Int64
	// dropEvery, if set, drops every so many queries, as a lossy line
	// does, and dropFirst so many at the start.
	dropEvery, dropFirst atomic.Int64
}

func newFakeResolver(t *testing.T, delay time.Duration) *fakeResolver {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{conn: c, delay: delay}
	go f.serve()
	t.Cleanup(func() { c.Close() })
	return f
}

func (f *fakeResolver) addr() Endpoint {
	return Endpoint{Scheme: SchemeUDP, Addr: f.conn.LocalAddr().(*net.UDPAddr).AddrPort()}
}

func (f *fakeResolver) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := f.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		seen := f.seen.Add(1)
		if every := f.dropEvery.Load(); f.silent.Load() || seen <= f.dropFirst.Load() || every > 0 && seen%every == 0 {
			continue
		}
		resp := answer(buf[:n], 0)
		if resp == nil {
			continue
		}
		forged := answer(buf[:n], 1)
		go func() {
			time.Sleep(f.delay)
			if f.forge.Load() {
				f.conn.WriteTo(forged, from)
			}
			f.conn.WriteTo(resp, from)
		}()
	}
}

// answer builds an empty NOERROR response to query, with its ID shifted.
func answer(query []byte, shiftID uint16) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID + shiftID, Response: true})
	b.StartQuestions()
	b.Question(q)
	msg, _ := b.Finish()
	return msg
}

func discardLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }

// queryID is that of the last query: some tests ask from a goroutine that outlives them.
var queryID atomic.Uint32

func query(t *testing.T) ([]byte, uint16) {
	t.Helper()
	id := uint16(queryID.Add(1))
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("x.t.example.com."), Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg, id
}

func testPool(resolvers []Endpoint, fanout int) *pool {
	return testPoolTwins(resolvers, fanout, TwinsAuto)
}

// testPoolTwins is testPool with twin queries as twins says.
func testPoolTwins(resolvers []Endpoint, fanout int, twins TwinsMode) *pool {
	p := newPool(resolvers, poolConfig{fanout: fanout, timeout: 300 * time.Millisecond, rate: 100000, twins: twins, log: discardLogger()})
	p.minBackoff = 200 * time.Millisecond
	p.maxBackoff = 400 * time.Millisecond
	return p
}

// roundTrip sends one query and waits for its answer or the timeout.
func roundTrip(t *testing.T, p *pool) (uint16, bool) {
	t.Helper()
	msg, id := query(t)
	p.WriteTo(msg, nil)
	p.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 4096)
	n, from, err := p.ReadFrom(buf)
	if err != nil {
		return 0, false
	}
	if _, ok := from.(transport.PeerAddr); !ok {
		t.Fatalf("ReadFrom address %v", from)
	}
	got, _ := parseQuestion(buf[:n])
	return got.id, got.id == id
}

func statsOf(p *pool, e Endpoint) ResolverStats {
	for _, s := range p.Stats() {
		if s.Endpoint == e {
			return s
		}
	}
	return ResolverStats{}
}

func TestPoolSetsDeadResolversAsideAndPrefersFastOnes(t *testing.T) {
	fast := newFakeResolver(t, 5*time.Millisecond)
	slow := newFakeResolver(t, 120*time.Millisecond)
	dead := newFakeResolver(t, 0)
	dead.silent.Store(true)
	// Without twins, which ask the slow one as often as the fast one until they know of no loss.
	p := testPoolTwins([]Endpoint{fast.addr(), slow.addr(), dead.addr()}, 1, TwinsOff)
	defer p.Close()

	// (Who is asked is drawn: of 80 the fast one is asked some 51 times and the slow one 27,
	// and in one run of 70 it was the other way round.)
	for i := 0; i < 200; i++ {
		roundTrip(t, p)
	}
	time.Sleep(350 * time.Millisecond) // let the last timeouts register

	f, s, d := statsOf(p, fast.addr()), statsOf(p, slow.addr()), statsOf(p, dead.addr())
	if d.Answered != 0 || d.Sent > 20 {
		t.Errorf("dead resolver: sent %d, answered %d; it should have been set aside", d.Sent, d.Answered)
	}
	if f.Answered <= s.Answered {
		t.Errorf("fast resolver answered %d, slow %d; fast should be preferred", f.Answered, s.Answered)
	}
	if f.RTT <= 0 || f.RTT >= s.RTT {
		t.Errorf("RTTs: fast %v, slow %v", f.RTT, s.RTT)
	}
}

// A resolver that looked bad once is not written off: the pool keeps
// trying it now and then, and moves to it when it turns out better.
func TestPoolExploresAndFindsTheBetterResolver(t *testing.T) {
	slow := newFakeResolver(t, 20*time.Millisecond)
	fast := newFakeResolver(t, time.Millisecond)
	fast.silent.Store(true)
	p := testPool([]Endpoint{slow.addr(), fast.addr()}, 1)
	p.explore = 4
	defer p.Close()

	// Until the fast one has failed and the slow one has answered, so
	// that the scores clearly favour the slow one.
	for statsOf(p, fast.addr()).Loss == 0 || statsOf(p, slow.addr()).Answered == 0 {
		roundTrip(t, p)
	}
	fast.silent.Store(false)
	before := statsOf(p, slow.addr()).Answered
	for i := 0; i < 200; i++ {
		roundTrip(t, p)
	}
	f, s := statsOf(p, fast.addr()), statsOf(p, slow.addr())
	if f.Answered < 100 || f.Answered <= s.Answered-before {
		t.Errorf("of 200 queries the fast resolver answered %d and the slow one %d", f.Answered, s.Answered-before)
	}
}

func TestPoolProbesAndRevivesAResolver(t *testing.T) {
	r := newFakeResolver(t, 0)
	r.silent.Store(true)
	p := testPool([]Endpoint{r.addr()}, 1)
	p.minBackoff, p.asideAfter = time.Second, 0
	defer p.Close()

	for i := 0; i < deadAfter; i++ {
		roundTrip(t, p)
	}
	if statsOf(p, r.addr()).Alive {
		t.Fatalf("resolver still alive after %d timeouts", deadAfter)
	}
	r.silent.Store(false)

	// Even while set aside, the only resolver is still probed, and an
	// answer brings it back.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, ok := roundTrip(t, p); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("resolver never revived")
		}
	}
	if s := statsOf(p, r.addr()); !s.Alive || s.Answered == 0 {
		t.Errorf("after reviving: %+v", s)
	}
}

func TestPoolDropsForgedResponses(t *testing.T) {
	r := newFakeResolver(t, 5*time.Millisecond)
	r.forge.Store(true)
	p := testPool([]Endpoint{r.addr()}, 1)
	defer p.Close()
	for i := 0; i < 10; i++ {
		id, ok := roundTrip(t, p)
		if !ok {
			t.Fatalf("query %d: got answer with ID %d", i, id)
		}
	}
}

func TestPoolFanout(t *testing.T) {
	a, b := newFakeResolver(t, 5*time.Millisecond), newFakeResolver(t, 5*time.Millisecond)
	p := testPool([]Endpoint{a.addr(), b.addr()}, 2)
	defer p.Close()
	msg, _ := query(t)
	p.WriteTo(msg, nil)
	p.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	for i := 0; i < 2; i++ {
		if _, _, err := p.ReadFrom(buf); err != nil {
			t.Fatalf("answer %d: %v", i, err)
		}
	}
	if a.seen.Load() != 1 || b.seen.Load() != 1 {
		t.Errorf("queries seen: %d and %d, want 1 each", a.seen.Load(), b.seen.Load())
	}
}

func TestPoolCloseStopsQueriesAndReads(t *testing.T) {
	r := newFakeResolver(t, 0)
	r.silent.Store(true)
	p := testPool([]Endpoint{r.addr()}, 1)
	msg, _ := query(t)
	p.WriteTo(msg, nil)
	done := make(chan struct{})
	go func() {
		p.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close waited for the query timeout")
	}
	if _, _, err := p.ReadFrom(make([]byte, 10)); !errors.Is(err, net.ErrClosed) {
		t.Errorf("ReadFrom after Close: %v", err)
	}
	if _, err := p.WriteTo(msg, nil); !errors.Is(err, net.ErrClosed) {
		t.Errorf("WriteTo after Close: %v", err)
	}
}

func TestUDPExchange(t *testing.T) {
	r := newFakeResolver(t, 5*time.Millisecond)
	r.forge.Store(true)
	msg, id := query(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	client := NewClient(r.addr(), Options{})
	defer client.Close()
	resp, rtt, err := client.Exchange(ctx, msg)
	if err != nil || rtt <= 0 {
		t.Fatalf("Exchange: %v (rtt %v)", err, rtt)
	}
	if got, _ := parseQuestion(resp); got.id != id {
		t.Errorf("Exchange returned the forged response")
	}

	r.silent.Store(true)
	ctx, cancel = context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, _, err := client.Exchange(ctx, msg); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("Exchange with a silent resolver: %v", err)
	}
}

// A resolver is set aside only once it has answered nothing over a few
// seconds of asking: four unanswered within a second on a lossy line are
// not enough; asked over asideAfter, they are. One that refuses is set
// aside on the count alone.
func TestAsideAfterSecondsOfSilence(t *testing.T) {
	start := time.Unix(1e9, 0)
	r := &resolver{}
	for i := range 2 * deadAfter {
		sent := start.Add(time.Duration(i) * 200 * time.Millisecond)
		if r.failure(sent, sent.Add(time.Second), true, asideAfter, minBackoff, maxBackoff) {
			t.Fatalf("set aside after %d queries unanswered over %v", i+1, sent.Sub(start))
		}
	}
	sent := start.Add(asideAfter)
	if !r.failure(sent, sent.Add(time.Second), true, asideAfter, minBackoff, maxBackoff) || r.usable(sent.Add(2*time.Second)) {
		t.Fatalf("not set aside after %v of queries unanswered", asideAfter)
	}
	r.mu.Lock()
	r.answeringLocked()
	r.mu.Unlock()
	for i := range deadAfter {
		died := r.failure(start, start, false, asideAfter, minBackoff, maxBackoff)
		if died != (i == deadAfter-1) {
			t.Fatalf("refused %d times: set aside %v", i+1, died)
		}
	}
}
