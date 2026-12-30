// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/awake"
	"github.com/iprodev/novracore/internal/transport"
)

// asleep has the device sleep for d, for this test alone, and wake now; 0: it does not.
func asleep(t *testing.T, d time.Duration) {
	awake.Pretend(d)
	t.Cleanup(func() { awake.Pretend(0) })
}

// newsOf is what the engine is told of a tunnel's ways.
type newsOf struct {
	mu   sync.Mutex
	news []transport.WayNews
}

func (o *newsOf) take(n transport.WayNews) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.news = append(o.news, n)
}

// of are the news that is is for.
func (o *newsOf) of(is func(n transport.WayNews) bool) []transport.WayNews {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(o.news), func(n transport.WayNews) bool { return !is(n) })
}

func against(n transport.WayNews) bool { return n.Counted || n.Choked } // the way
func ended(n transport.WayNews) bool   { return n.Lost || n.Left }

// sleptRig is a tunnel over w on which something was asked and answered.
func sleptRig(t *testing.T, w *chokingWay, srv testServer) (tn *tunnel, stream net.Conn, news *newsOf) {
	t.Helper()
	news = &newsOf{}
	tn = newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), transport.Env{Trial: transport.NewGate(), Ways: news.take})
	stream, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { stream.Close() })
	askEcho(t, stream, 2<<10)
	settle(t, tn.current().d)
	return tn, stream, news
}

// settle waits until nothing was under way on d's ways for a moment, nor due on them, as before
// a device sleeps.
func settle(t *testing.T, d *durable) {
	t.Helper()
	busy := time.Now()
	for end := busy.Add(5 * time.Second); time.Since(busy) < 100*time.Millisecond; time.Sleep(5 * time.Millisecond) {
		d.mu.Lock()
		if slices.ContainsFunc(d.ways, func(w *way) bool { return w.inflightLen > 0 || !w.pingAt.IsZero() || !d.dueSince(w).IsZero() }) {
			busy = time.Now()
		}
		d.mu.Unlock()
		if busy.After(end) {
			t.Fatal("something is under way still")
		}
	}
}

// The device slept, and its connection does not answer once it is awake. That is held against
// neither the network nor the kind of way, however long it slept; and where it slept for so long
// that the connection is no more another is made at once, with nothing waited for. One that
// goes silent on a device that was awake counts as ever.
func TestAConnectionThatWasSleptThrough(t *testing.T) {
	for _, tc := range []struct {
		what        string
		slept       time.Duration
		before      bool // something it had been sent before is read as it wakes
		least, most time.Duration
		counted     int
	}{
		{"awake", 0, false, 2 * time.Second, 5 * time.Second, 1},
		{"asleep for ten seconds", 10 * time.Second, false, 2 * time.Second, 5 * time.Second, 0},
		{"asleep for ten seconds, and something read since", 10 * time.Second, true, 2 * time.Second, 5 * time.Second, 0},
		{"asleep for a hundred seconds", 100 * time.Second, false, 0, 900 * time.Millisecond, 0},
		{"asleep for a hundred seconds, and something read since", 100 * time.Second, true, 0, 900 * time.Millisecond, 0},
	} {
		t.Run(tc.what, func(t *testing.T) {
			srv := startEchoServer(t, true)
			w := newChokingWay(t, srv.addr)
			tn, stream, news := sleptRig(t, w, srv)
			own := tn.lane0().own
			w.stopAll()
			asleep(t, tc.slept)
			if tc.before {
				d := tn.current().d
				d.mu.Lock()
				own.heard = time.Now()
				d.mu.Unlock()
			}
			took := askEcho(t, stream, 2<<10)
			if took < tc.least || took > tc.most {
				t.Errorf("answered after %v, want between %v and %v", took, tc.least, tc.most)
			}
			if n := w.made.Load(); n != 2 {
				t.Errorf("%d connections, want 2", n)
			}
			// The one before is waited for as long again as it was silent, where it may yet answer.
			for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && len(news.of(ended)) == 0; {
				time.Sleep(20 * time.Millisecond)
			}
			if got := news.of(ended); len(got) != 1 || len(news.of(against)) != tc.counted {
				t.Errorf("the engine was told of %d connections that ended, want one, and held against the way or not: %v, %+v", len(got), tc.counted > 0, got)
			}
			tn.mu.Lock()
			young := tn.lane0().young
			tn.mu.Unlock()
			if young != tc.counted {
				t.Errorf("%d in a row lost young, want %d", young, tc.counted)
			}
			if took := askEcho(t, stream, 60<<10); took > time.Second {
				t.Errorf("the new connection took %v", took)
			}
		})
	}
}

// So it is with one that was being made as the device fell asleep, and is there once it woke:
// what the server had answered by then is read only now, and it may have given up the connection
// since. One whose making was begun after counts as ever.
func TestAConnectionThatWasBeingMadeAsTheDeviceSlept(t *testing.T) {
	for _, during := range []bool{true, false} {
		srv := startEchoServer(t, true)
		w := newChokingWay(t, srv.addr)
		w.slow.Store(int64(300 * time.Millisecond))
		news := &newsOf{}
		tn := newTestTunnel(t, w.ln.Addr().String(), userKeys(t, srv.public), transport.Env{Trial: transport.NewGate(), Ways: news.take})
		if during {
			time.AfterFunc(100*time.Millisecond, func() { awake.Pretend(30 * time.Second) })
			t.Cleanup(func() { awake.Pretend(0) })
		} else {
			asleep(t, 30*time.Second)
		}
		stream, err := tn.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		askEcho(t, stream, 2<<10) // the server has the session
		w.slow.Store(0)
		w.stopAll()
		if took := askEcho(t, stream, 2<<10); took > 5*time.Second {
			t.Errorf("answered after %v", took)
		}
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end) && len(news.of(ended)) == 0; {
			time.Sleep(20 * time.Millisecond)
		}
		want := 1
		if during {
			want = 0
		}
		if got := news.of(ended); len(got) != 1 || len(news.of(against)) != want {
			t.Errorf("slept in the middle of its making: %v; the engine was told %+v", during, got)
		}
	}
}

// One that is cut as the device wakes, the server having ended it, was not cut by the network
// either; and one that is cut while it is awake may have been.
func TestAConnectionThatIsCutAsTheDeviceWakes(t *testing.T) {
	for _, slept := range []time.Duration{0, 10 * time.Second} {
		srv := startEchoServer(t, true)
		w := newCutWay(t, srv.addr)
		news := &newsOf{}
		tn := newTestTunnel(t, w.addr(), userKeys(t, srv.public), transport.Env{Trial: transport.NewGate(), Ways: news.take})
		stream, err := tn.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer stream.Close()
		askEcho(t, stream, 2<<10)
		asleep(t, slept)
		w.cut()
		if took := askEcho(t, stream, 2<<10); took > 2*time.Second {
			t.Errorf("slept for %v: answered after %v", slept, took)
		}
		lost := news.of(func(n transport.WayNews) bool { return n.Lost })
		if len(lost) != 1 || lost[0].Counted != (slept == 0) || lost[0].Choked {
			t.Errorf("slept for %v: the engine was told %+v", slept, lost)
		}
	}
}

// A phone in a pocket wakes for a moment now and then: no connection is made for that alone.
func TestNoConnectionIsMadeForWakingAlone(t *testing.T) {
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	_, stream, _ := sleptRig(t, w, srv)
	w.stopAll()
	asleep(t, 100*time.Second)
	time.Sleep(600 * time.Millisecond) // it is pinged after 1.2 s at the soonest
	if n := w.made.Load(); n != 1 {
		t.Errorf("%d connections, nothing having been asked", n)
	}
	if took := askEcho(t, stream, 2<<10); took > 900*time.Millisecond {
		t.Errorf("answered after %v", took)
	}
}

// After a long sleep the server has let the session go too: it ends, and the next stream begins
// another, as soon as the server says so.
func TestASessionThatIsGoneWhenTheDeviceWakes(t *testing.T) {
	saved := serverDurable
	serverDurable.linger = 100 * time.Millisecond
	defer func() { serverDurable = saved }()
	srv := startEchoServer(t, true)
	w := newChokingWay(t, srv.addr)
	tn, stream, news := sleptRig(t, w, srv)
	w.stopAll()
	w.alone.Store(true)
	srv.sessions.mu.Lock()
	var kept []*durable
	for _, s := range srv.sessions.byName {
		kept = append(kept, s.d)
	}
	srv.sessions.mu.Unlock()
	for _, d := range kept {
		d.mu.Lock()
		ways := slices.Clone(d.ways)
		d.mu.Unlock()
		for _, w := range ways {
			d.leave(w)
		}
	}
	for end := time.Now().Add(5 * time.Second); srv.sessions.Len() > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the server has the session still")
		}
	}
	asleep(t, 10*time.Minute)
	began := time.Now()
	stream.SetDeadline(began.Add(10 * time.Second))
	stream.Write([]byte("x"))
	if _, err := stream.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stream of a session that the server let go goes on")
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("that the session is no more was known after %v", took)
	}
	again, err := tn.OpenStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	askEcho(t, again, 2<<10)
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("another session answered after %v", took)
	}
	if got := news.of(against); len(got) != 0 {
		t.Errorf("held against the way: %+v", got)
	}
}

// Of a QUIC connection that is no more none of the server's ports knows: they are not tried. One
// that was slept through for a while alone goes on over them as ever.
func TestPortsAreNotTriedOfAConnectionThatIsNoMore(t *testing.T) {
	for _, tc := range []struct {
		slept       time.Duration
		left        int
		least, most time.Duration
	}{{100 * time.Second, 0, 0, 300 * time.Millisecond}, {20 * time.Second, portsInARow, 3 * portSilent, 5 * time.Second}} {
		l := newPortsLine()
		a, _, choked := portsRig(t, l)
		l.setShut(func(int) bool { return true })
		asleep(t, tc.slept)
		began := time.Now()
		a.Write([]byte("x"))
		select {
		case at := <-choked:
			if took := at.Sub(began); took < tc.least || took > tc.most || l.portsLeft() != tc.left {
				t.Errorf("slept for %v: taken for silent after %v and %d ports", tc.slept, took, l.portsLeft())
			}
		case <-time.After(8 * time.Second):
			t.Errorf("slept for %v: not taken for silent at all", tc.slept)
		}
		time.Sleep(2 * portSilent)
		if n := l.portsLeft(); n != tc.left {
			t.Errorf("slept for %v: %d ports left in the end", tc.slept, n)
		}
	}
}

// A write that waits on such a connection, which takes no more, does not hold that up.
func TestAWriteThatWaitedAsTheDeviceSlept(t *testing.T) {
	a := newDurable(clientDurable, testLogger("client"))
	near, far := net.Pipe()
	defer a.Close()
	defer far.Close()
	choked := make(chan time.Time, 1)
	w, err := a.attachWay(near, 0, wayOptions{onChoke: func(*way) { choked <- time.Now() }})
	if err != nil {
		t.Fatal(err)
	}
	a.Write([]byte("x")) // nobody reads it: the way's writer waits
	time.Sleep(100 * time.Millisecond)
	asleep(t, 100*time.Second)
	began := time.Now()
	select {
	case at := <-choked:
		if took := at.Sub(began); took > time.Second {
			t.Errorf("taken for one that is no more after %v", took)
		}
		if a.lapseOf(w) != 100*time.Second {
			t.Errorf("slept for %v", a.lapseOf(w))
		}
	case <-time.After(5 * time.Second):
		t.Error("the write waits on")
	}
}

// A way over DNS, beside which none is made, is made again as one that is lost: once the server
// has let it go, which is later than a QUIC connection ends.
func TestAWayOverDNSThatWasSleptThrough(t *testing.T) {
	for _, tc := range []struct {
		slept time.Duration
		lost  bool
	}{{60 * time.Second, false}, {100 * time.Second, true}} {
		a := newDurable(clientDurable, testLogger("client"))
		near, far := net.Pipe()
		go io.Copy(io.Discard, far)
		lost := make(chan error, 1)
		if _, err := a.attachWay(near, 0, wayOptions{last: true, onLost: func(err error) { lost <- err }}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(50 * time.Millisecond)
		asleep(t, tc.slept)
		a.Write([]byte("x"))
		select {
		case err := <-lost:
			var wl *WayLoss
			if !tc.lost || !errors.As(err, &wl) || !errors.Is(err, errLapsed) || wl.Counted || wl.Slept != tc.slept {
				t.Errorf("slept for %v: lost, %+v", tc.slept, err)
			}
		case <-time.After(time.Second):
			if tc.lost {
				t.Errorf("slept for %v: kept", tc.slept)
			}
		}
		a.Close()
		far.Close()
	}
}
