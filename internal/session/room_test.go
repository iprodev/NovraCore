// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtaci/smux"

	"github.com/iprodev/novracore/internal/transport"
)

// streamsOver are two ends of a session with streams: open opens one from
// the first end, whose other end serve is given.
func streamsOver(t *testing.T, a, b *durable, serve func(net.Conn)) (open func() net.Conn) {
	t.Helper()
	server, err := smux.Server(b, durableSmuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	client, err := smux.Client(a, durableSmuxConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close(); client.Close(); server.Close() })
	go func() {
		for {
			s, err := server.AcceptStream()
			if err != nil {
				return
			}
			go func() { defer s.Close(); serve(b.watch(s)) }()
		}
	}()
	return func() net.Conn {
		s, err := client.OpenStream()
		if err != nil {
			t.Fatal(err)
		}
		return a.watch(s)
	}
}

// What a stream says while others download over DNS does not wait behind
// all that those have been given to send: it has its turn among them, both
// ways.
func TestStreamsTakeTurnsOverDNS(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	// 100 KiB a second: a download's mebibyte takes ten.
	joinWay(t, a, b, 40*time.Millisecond, true)
	var down atomic.Int64
	open := streamsOver(t, a, b, func(s net.Conn) {
		ask := make([]byte, 1)
		if _, err := io.ReadFull(s, ask); err != nil {
			return
		}
		if ask[0] == 'd' {
			for chunk := make([]byte, 32<<10); ; {
				if _, err := s.Write(chunk); err != nil {
					return
				}
			}
		}
		s.Write([]byte("here"))
	})
	for range 3 {
		s := open()
		if _, err := s.Write([]byte("d")); err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := s.Read(buf)
				down.Add(int64(n))
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(3 * time.Second)
	if n := down.Load(); n < 100<<10 {
		t.Fatalf("the downloads brought %d bytes in 3 s", n)
	}
	for range 3 {
		start := time.Now()
		s := open()
		s.SetDeadline(start.Add(30 * time.Second))
		if _, err := s.Write([]byte("q")); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(s, got); err != nil || string(got) != "here" {
			t.Fatalf("%q, %v", got, err)
		}
		took := time.Since(start)
		t.Logf("answered in %v beside three downloads", took.Round(time.Millisecond))
		if took > 3*time.Second {
			t.Errorf("a new stream's answer took %v", took)
		}
		s.Close()
	}
}

// Streams whose far end reads nothing, their windows full, keep no room from
// the others, however many they are.
func TestStreamsThatAreNotReadKeepNoRoom(t *testing.T) {
	const unread = 12
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	joinWay(t, a, b, 0, true)
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	var came atomic.Int32
	open := streamsOver(t, a, b, func(s net.Conn) {
		if came.Add(1) <= unread {
			<-hold
			runtime.KeepAlive(s) // smux closes a stream nothing holds
			return
		}
		io.ReadFull(s, make([]byte, 1))
		s.Write([]byte("here"))
	})
	var wrote atomic.Int64
	for range unread {
		s := open()
		go func() {
			for {
				n, err := s.Write(make([]byte, 32<<10)) // until its window is full
				if wrote.Add(int64(n)); err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(2 * time.Second)
	if n := wrote.Load(); n < unread*192<<10 {
		t.Fatalf("the streams wrote only %d bytes: their windows are not full", n)
	}
	for range 3 {
		start := time.Now()
		s := open()
		s.SetDeadline(start.Add(10 * time.Second))
		if _, err := s.Write([]byte("q")); err != nil {
			t.Fatalf("beside streams that are not read: %v after %v", err, time.Since(start))
		}
		got := make([]byte, 4)
		if _, err := io.ReadFull(s, got); err != nil || string(got) != "here" {
			t.Fatalf("beside streams that are not read: %q, %v after %v", got, err, time.Since(start))
		}
		if took := time.Since(start); took > time.Second {
			t.Errorf("beside streams that are not read, an answer took %v", took)
		}
		s.Close()
	}
}

// A write that waits for its turn ends at its deadline, or as its stream is
// closed; and goes on at once when a way not over DNS carries the session.
func TestAWriteThatWaitsForItsTurn(t *testing.T) {
	// The way takes less than a stream's window: its turn is what a write
	// waits for, not the far end's reading.
	cfg := quick()
	cfg.wayWindow = 64 << 10
	a, b := newDurable(cfg, nil), newDurable(cfg, nil)
	_, held := joinWay(t, a, b, 0, true)
	open := streamsOver(t, a, b, func(s net.Conn) { io.Copy(io.Discard, s) })
	first, second, third := open(), open(), open()
	time.Sleep(100 * time.Millisecond)
	held.Store(true)
	// The way is stuck: a write of more than the session takes waits.
	write := func(s net.Conn) <-chan error {
		done := make(chan error, 1)
		go func() { _, err := s.Write(make([]byte, 24<<20)); done <- err }()
		return done
	}
	waits := func(done <-chan error, what string) {
		t.Helper()
		select {
		case err := <-done:
			t.Fatalf("%s did not wait: %v", what, err)
		case <-time.After(300 * time.Millisecond):
		}
	}
	ends := func(done <-chan error, what string) error {
		t.Helper()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatalf("%s waits on", what)
			return nil
		}
	}
	one, two := write(first), write(second)
	waits(one, "a write to a way that is stuck")
	first.SetWriteDeadline(time.Now())
	if err := ends(one, "a write past its deadline"); !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, smux.ErrTimeout) {
		t.Errorf("past its deadline: %v", err)
	}
	second.Close()
	if err := ends(two, "a write to a closed stream"); err == nil {
		t.Error("a write to a closed stream went on")
	}
	three := write(third)
	waits(three, "a write after them")
	joinWay(t, a, b, 0, false)
	if err := ends(three, "a write with a way not over DNS there"); err != nil {
		t.Errorf("over TLS: %v", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.queue) != 0 || a.letting != 0 {
		t.Errorf("%d writes wait, %d bytes are let write, with none under way", len(a.queue), a.letting)
	}
}

// Streams whose programs stopped reading do not stop the others of the
// session.
func TestStreamsNotReadStopNoOthers(t *testing.T) {
	const unread = 16
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	joinWay(t, a, b, 0, false)
	hold := make(chan struct{})
	t.Cleanup(func() { close(hold) })
	var came atomic.Int32
	open := streamsOver(t, a, b, func(s net.Conn) {
		held := came.Add(1) <= unread
		io.ReadFull(s, make([]byte, 1)) // its window opens whole
		if held {
			<-hold
			runtime.KeepAlive(s)
			return
		}
		s.Write([]byte("here"))
	})
	var wrote atomic.Int64
	for range unread {
		s := open()
		go func() {
			for {
				n, err := s.Write(make([]byte, 32<<10))
				if wrote.Add(int64(n)); err != nil {
					return
				}
			}
		}()
	}
	for deadline := time.Now().Add(20 * time.Second); wrote.Load() < unread<<20*9/10; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d streams that are not read wrote only %d bytes: the session stopped", unread, wrote.Load())
		}
	}
	start := time.Now()
	s := open()
	s.SetDeadline(start.Add(5 * time.Second))
	s.Write([]byte("q"))
	got := make([]byte, 4)
	if _, err := io.ReadFull(s, got); err != nil || string(got) != "here" {
		t.Errorf("beside %d streams that are not read: %q, %v", unread, got, err)
	}
}

// Of the streams that wait to write, the one that was let write least goes first: one that
// is new, or says little, before those that write on and on, but no more than a little
// ahead of them; over short connections too. Over DNS that makes no difference
// (TestTheLeastToSayGoesFirst).
func TestTheStreamThatWroteLeastGoesFirst(t *testing.T) {
	const much = 1 << 20
	for _, c := range []struct {
		name string
		way  *way
		want []uint64
	}{
		{"a slow way", &way{}, []uint64{0, 5000, much - 100, much, much + 2000}},
		{"no way", nil, []uint64{0, 5000, much - 100, much, much + 2000}},
		{"DNS", &way{last: true}, []uint64{much, much + 2000, 0, much - 100, 5000}},
		{"short connections", &way{short: true}, []uint64{0, 5000, much - 100, much, much + 2000}},
	} {
		d := newDurable(serverDurable, nil)
		d.primary, d.turns = c.way, much
		now, wrote := time.Now(), map[*turn]uint64{}
		for _, n := range []uint64{much, much + 2000, 0, much - 100, 5000} {
			w := &turn{from: d.stands(&had{n: n, at: now}, now)}
			wrote[w], d.queue = n, append(d.queue, w)
		}
		var went []uint64
		for len(d.queue) > 0 {
			i := d.nextTurn()
			went, d.queue = append(went, wrote[d.queue[i]]), slices.Delete(d.queue, i, i+1)
		}
		if !slices.Equal(went, c.want) {
			t.Errorf("%s: those that wrote so much went in the order %v, not %v", c.name, went, c.want)
		}
		if from := d.stands(&had{}, now); from != much-turnLead {
			t.Errorf("a stream that is new stands at %d, the others at %d", from, much)
		}
		if from := d.stands(&had{n: much, at: now.Add(-quietFor)}, now); from != much-turnLead {
			t.Errorf("a stream that had nothing to write for a while stands at %d, the others at %d", from, much)
		}
	}
}

// Over DNS the stream with the least to say goes first. Of those with much to say one goes on,
// the one that has for longest, and then the next.
func TestTheLeastToSayGoesFirst(t *testing.T) {
	d := newDurable(serverDurable, nil)
	d.primary = &way{last: true}
	began := time.Now()
	for _, s := range []struct{ left, since int }{{1 << 20, 0}, {100, 3}, {60 << 10, 2}, {3000, 1}, {1 << 30, 1}, {100, 2}} {
		d.queue = append(d.queue, &turn{left: s.left, of: &had{since: began.Add(time.Duration(s.since) * time.Second)}})
	}
	var went []int
	for len(d.queue) > 0 {
		i := d.nextTurn()
		went, d.queue = append(went, d.queue[i].left), slices.Delete(d.queue, i, i+1)
	}
	if want := []int{100, 100, 3000, 1 << 20, 1 << 30, 60 << 10}; !slices.Equal(went, want) {
		t.Errorf("those with so much to say went in the order %v, not %v", went, want)
	}
}

// Two downloads at once over DNS, and datagrams on and on beside them: one is whole when the other
// has hardly begun, and what is small waits for none of them.
func TestDownloadsOverDNSOneAfterAnother(t *testing.T) {
	a, b := newDurable(quick(), nil), newDurable(quick(), nil)
	const pace = 40 * time.Millisecond // 100 KiB a second
	joinWay(t, a, b, pace, true)
	const size = 200 << 10
	open := streamsOver(t, a, b, func(s net.Conn) {
		ask := make([]byte, 1)
		if _, err := io.ReadFull(s, ask); err != nil {
			return
		}
		left := size
		behind := func() (int, bool) { return max(left-32<<10, 0), false }
		switch ask[0] {
		case 'd': // what is behind what it writes is known
			s.(*watched).NetConn().(transport.Backed).BackedBy(behind, false)
		case 'u': // and here it is not
			for {
				if _, err := s.Write(make([]byte, 1300)); err != nil {
					return
				}
			}
		case 's':
			left = 2000
			s.(*watched).NetConn().(transport.Backed).BackedBy(behind, false)
		}
		for ; left > 0; left -= 32 << 10 {
			if _, err := s.Write(make([]byte, min(left, 32<<10))); err != nil {
				return
			}
		}
	})
	flow := open()
	flow.Write([]byte("u"))
	go io.Copy(io.Discard, flow)
	began := time.Now()
	done := make(chan time.Duration, 2)
	for range 2 {
		s := open()
		go func() {
			s.Write([]byte("d"))
			s.SetReadDeadline(time.Now().Add(20 * time.Second))
			if _, err := io.ReadFull(s, make([]byte, size)); err != nil {
				t.Error(err)
			}
			done <- time.Since(began)
		}()
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond)
	for range 3 {
		s, asked := open(), time.Now()
		s.Write([]byte("s"))
		s.SetReadDeadline(time.Now().Add(20 * time.Second))
		if _, err := io.ReadFull(s, make([]byte, 2000)); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(asked); took > time.Second {
			t.Errorf("2000 bytes took %v beside two downloads and datagrams", took)
		}
		s.Close()
	}
	first, second := <-done, <-done
	if first > second*2/3 {
		t.Errorf("the one was whole after %v, the other after %v: they went by turns", first, second)
	}
}

// What an application had left to say as it closed its connection is dropped a moment later, over
// DNS, and where it is of no use to anyone; it goes on over every other way, and to other ports.
func TestWhatIsLeftOfAnApplicationThatIsGone(t *testing.T) {
	for _, tc := range []struct{ dns, dropped, gone, goes bool }{
		{dns: true, dropped: true, gone: true},
		{dns: true, dropped: true, goes: true},
		{dns: true, gone: true, goes: true},
		{dropped: true, gone: true, goes: true},
	} {
		d := newDurable(quick(), nil)
		defer d.Close()
		d.mu.Lock()
		d.cfg.queued = 1
		d.primary, d.letting = &way{last: tc.dns}, 1<<30 // there is no room
		d.mu.Unlock()
		near, far := net.Pipe()
		defer far.Close()
		go io.Copy(io.Discard, far)
		r := newRoomy(near, d)
		defer r.Close()
		r.BackedBy(func() (int, bool) { return 5000, tc.gone }, tc.dropped)
		ended := make(chan error, 1)
		began := time.Now()
		go func() {
			_, err := r.Write(make([]byte, 300))
			ended <- err
		}()
		select {
		case err := <-ended:
			if took := time.Since(began); tc.goes || !errors.Is(err, errUnsaid) || took < leftFor {
				t.Errorf("%+v: ended after %v with %v", tc, took, err)
			}
			continue
		case <-time.After(3 * leftFor):
		}
		if !tc.goes {
			t.Errorf("%+v: still waits to go", tc)
			continue
		}
		d.mu.Lock()
		d.letting = 0
		d.letOn()
		d.mu.Unlock()
		if err := <-ended; err != nil {
			t.Errorf("%+v: once there was room: %v", tc, err)
		}
	}
}
