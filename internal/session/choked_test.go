// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// chokingWay is a way to the server through a network that lets the first
// bytes of each connection through and then stops carrying it without a
// word, and whose line may stall: nothing on it comes through until it goes
// on, and then all of it does.
type chokingWay struct {
	ln    net.Listener
	after atomic.Int64 // bytes from the server on each connection; 0, all
	// within is how long each is carried; 0, as long as it is there.
	within atomic.Int64
	slow   atomic.Int64 // how long the server's first word on each takes more
	mute   atomic.Int32 // nothing goes through each so-manieth from its start; 0, none
	alone  atomic.Bool  // one end does not hear that the other was closed
	made   atomic.Int32

	mu    sync.Mutex
	times []time.Time    // when each connection was made
	stops []*atomic.Bool // that nothing goes through each any more
	stall chan struct{}  // closed when the stall ends
}

// stopAll has nothing go through the connections there are any more. The next go on.
func (w *chokingWay) stopAll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, stop := range w.stops {
		stop.Store(true)
	}
}

func newChokingWay(t *testing.T, target string) *chokingWay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &chokingWay{ln: ln}
	var conns []net.Conn
	t.Cleanup(func() {
		ln.Close()
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", target)
			if err != nil {
				c.Close()
				continue
			}
			n, mute := w.made.Add(1), w.mute.Load()
			var choked atomic.Bool
			choked.Store(mute > 0 && n%mute == 0)
			w.mu.Lock()
			w.times = append(w.times, time.Now())
			w.stops = append(w.stops, &choked)
			conns = append(conns, c, s)
			w.mu.Unlock()
			if d := w.within.Load(); d > 0 {
				time.AfterFunc(time.Duration(d), func() { choked.Store(true) })
			}
			go w.pass(c, s, &choked, 0, false)
			go w.pass(s, c, &choked, w.after.Load(), true)
		}
	}()
	return w
}

func (w *chokingWay) pass(from, to net.Conn, choked *atomic.Bool, after int64, server bool) {
	defer func() {
		if !w.alone.Load() {
			to.Close()
		}
	}()
	buf := make([]byte, 16<<10)
	var came int64
	for {
		n, err := from.Read(buf)
		if err != nil {
			return
		}
		if came == 0 && server {
			time.Sleep(time.Duration(w.slow.Load()))
		}
		w.mu.Lock()
		stall := w.stall
		w.mu.Unlock()
		if stall != nil {
			<-stall
		}
		if came += int64(n); after > 0 && came > after {
			choked.Store(true)
		}
		if choked.Load() {
			continue
		}
		if _, err := to.Write(buf[:n]); err != nil {
			return
		}
	}
}

func (w *chokingWay) stallFor(d time.Duration) {
	end := make(chan struct{})
	w.mu.Lock()
	w.stall = end
	w.mu.Unlock()
	time.AfterFunc(d, func() {
		w.mu.Lock()
		w.stall = nil
		w.mu.Unlock()
		close(end)
	})
}

// chokedRig is a tunnel over w, a stream through it, and what the engine is
// told of its ways.
func chokedRig(t *testing.T, w *chokingWay, srv testServer) (stream net.Conn, lost chan transport.WayNews) {
	t.Helper()
	lost = make(chan transport.WayNews, 64)
	tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), transport.Env{Trial: transport.NewGate(), Ways: func(n transport.WayNews) {
		if n.Lost {
			lost <- n
		}
	}})
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	return stream, lost
}

// askEcho sends size bytes and reads them back, and says how long it took.
func askEcho(t *testing.T, stream net.Conn, size int) time.Duration {
	t.Helper()
	began := time.Now()
	stream.SetDeadline(began.Add(30 * time.Second))
	go stream.Write(make([]byte, size))
	if _, err := io.ReadFull(stream, make([]byte, size)); err != nil {
		t.Fatalf("what was asked got no answer: %v", err)
	}
	return time.Since(began)
}

// A connection the network stops after its first bytes, with an answer due:
// within some three seconds another is made beside it, the stream open
// through it goes on over that, and the one before counts as choked, with
// what went and came on it.
func TestAChokedConnectionIsReplaced(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	w.after.Store(30 << 10)
	stream, lost := chokedRig(t, w, srv)
	askEcho(t, stream, 2<<10)
	w.after.Store(0) // the next connection goes on
	if took := askEcho(t, stream, 60<<10); took > 5*time.Second {
		t.Errorf("the stream went on only after %v", took)
	} else {
		t.Logf("the stream went on after %v", took)
	}
	select {
	case n := <-lost:
		if !n.Choked || !n.Counted || n.Count.PacketsDown == 0 || n.Count.PacketsUp == 0 || n.Count.BytesDown == 0 || n.Count.BytesDown > 40<<10 || n.Lived > 2*time.Second {
			t.Errorf("the engine was told %+v", n)
		} else {
			t.Logf("choked after %v: %+v", n.Lived, n.Count)
		}
	case <-time.After(5 * time.Second):
		t.Error("the engine was not told of it")
	}
	if n := w.made.Load(); n != 2 {
		t.Errorf("%d connections, want 2", n)
	}
	if took := askEcho(t, stream, 60<<10); took > time.Second {
		t.Errorf("the new connection took %v", took)
	}
}

// Where every connection is stopped after its first bytes, a stream still
// goes on, over one connection after another.
func TestAStreamGoesOnOverChokedConnections(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	w.after.Store(40 << 10)
	stream, _ := chokedRig(t, w, srv)
	took := askEcho(t, stream, 100<<10)
	t.Logf("100 KiB there and back in %v, over %d connections of 40 KiB each", took, w.made.Load())
}

// The whole line stalls, the connection and the one made beside it alike:
// nothing is counted against the way, the connection is kept, no more than
// one is made beside it at a time, and what was asked is answered once the
// line goes on.
func TestAStalledLineBlamesNoWay(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	stream, lost := chokedRig(t, w, srv)
	askEcho(t, stream, 2<<10)
	w.stallFor(12 * time.Second)
	if took := askEcho(t, stream, 60<<10); took < 11*time.Second || took > 15*time.Second {
		t.Errorf("answered after %v, the line having stalled for 12 s", took)
	}
	time.Sleep(time.Second)
	select {
	case n := <-lost:
		t.Errorf("counted, the line having stalled: %+v", n)
	default:
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if n := len(w.times); n < 2 || n > 5 {
		t.Errorf("%d connections in all", n)
	}
	for i := 2; i < len(w.times); i++ {
		if gap := w.times[i].Sub(w.times[i-1]); gap < freshWithin[0] {
			t.Errorf("connection %d was made %v after the one before, which was still on trial", i+1, gap)
		}
	}
}

// A connection with nothing asked on it is not taken for choked, however
// long it is quiet.
func TestAnIdleConnectionIsKept(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	stream, _ := chokedRig(t, w, srv)
	askEcho(t, stream, 2<<10)
	time.Sleep(8 * time.Second)
	askEcho(t, stream, 2<<10)
	if n := w.made.Load(); n != 1 {
		t.Errorf("%d connections", n)
	}
}

// Asked for (Env.Prove), the server fills a stage's first way with 64 KiB,
// none of it the session's; where the network stops the way before, that
// much is known of it; and a server that does not know how is not asked.
func TestAWayIsFilled(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	proofOf := func(prove bool) (transport.Proof, bool) {
		tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), transport.Env{Prove: prove})
		if err := tn.Warm(context.Background()); err != nil {
			t.Fatal(err)
		}
		tn.Quiet(true)
		var p transport.Proof
		var ok bool
		for end := time.Now().Add(1500 * time.Millisecond); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if p, ok = tn.Proof(); !ok || p.Came == p.Asked {
				break
			}
		}
		return p, ok
	}
	if p, ok := proofOf(true); !ok || p.Asked != transport.ProofSize || p.Came != p.Asked || p.Count.BytesDown < transport.ProofSize {
		t.Errorf("a way that carries: %+v %v", p, ok)
	}
	w.after.Store(20 << 10)
	if p, ok := proofOf(true); !ok || p.Came >= p.Asked || p.Count.PacketsDown == 0 {
		t.Errorf("a way stopped after 20 KiB: %+v %v", p, ok)
	}
	if _, ok := proofOf(false); ok {
		t.Error("filled without being asked to")
	}
}

// Where more is asked for (Env.ProveSize), as where a way was stopped soon after
// it was taken, the server fills the way with so much; and one of before, which
// has no more than 64 KiB to give, is asked for that.
func TestAWayIsFilledWithMore(t *testing.T) {
	proofOf := func(srv testServer, after int64, size uint64) transport.Proof {
		t.Helper()
		w := newChokingWay(t, srv.addr)
		w.after.Store(after)
		tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), transport.Env{Prove: true, ProveSize: size})
		if err := tn.Warm(context.Background()); err != nil {
			t.Fatal(err)
		}
		tn.Quiet(true)
		var p transport.Proof
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			var ok bool
			if p, ok = tn.Proof(); !ok {
				t.Fatal("not filled")
			}
			if p.Came == p.Asked {
				break
			}
		}
		return p
	}
	srv := startEchoServer(t, true)
	for _, size := range []uint64{0, transport.ProofSize, 2 * transport.ProofSize, transport.ProofMost} {
		want := max(size, transport.ProofSize)
		if p := proofOf(srv, 0, size); p.Asked != want || p.Came != want {
			t.Errorf("asked for %d: %+v", size, p)
		}
	}
	// A network that stops a connection after 100 KB.
	if p := proofOf(srv, 100<<10, 0); p.Came != p.Asked {
		t.Errorf("64 KiB of 100 KB did not come: %+v", p)
	}
	if p := proofOf(srv, 100<<10, 2*transport.ProofSize); p.Came >= p.Asked || p.Came < transport.ProofSize {
		t.Errorf("128 KiB came over a connection stopped after 100 KB: %+v", p)
	}
	serverFillsMore = false
	defer func() { serverFillsMore = true }()
	if p := proofOf(startEchoServer(t, true), 0, 2*transport.ProofSize); p.Asked != transport.ProofSize || p.Came != p.Asked {
		t.Errorf("of a server that fills with 64 KiB: %+v", p)
	}
}
