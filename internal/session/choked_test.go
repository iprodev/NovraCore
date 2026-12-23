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
	made  atomic.Int32

	mu    sync.Mutex
	times []time.Time   // when each connection was made
	stall chan struct{} // closed when the stall ends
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
			w.made.Add(1)
			w.mu.Lock()
			w.times = append(w.times, time.Now())
			conns = append(conns, c, s)
			w.mu.Unlock()
			var choked atomic.Bool
			go w.pass(c, s, &choked, 0)
			go w.pass(s, c, &choked, w.after.Load())
		}
	}()
	return w
}

func (w *chokingWay) pass(from, to net.Conn, choked *atomic.Bool, after int64) {
	defer to.Close()
	buf := make([]byte, 16<<10)
	var came int64
	for {
		n, err := from.Read(buf)
		if err != nil {
			return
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
