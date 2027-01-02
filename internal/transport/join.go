// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Quiet is how long an answer may be silent once the asking side has
// finished sending and the answering side could not be told so.
const Quiet = 2 * time.Minute

// halfCloser is a connection of which one direction can be ended.
type halfCloser interface{ CloseWrite() error }

// aborter is a connection that can be ended as failed, so that its far
// side learns that what it got may be cut short.
type aborter interface{ Abort() error }

// abort ends c as failed: with Abort, where it has it, with a reset for a
// TCP connection, and otherwise by closing it.
func abort(c net.Conn) {
	switch c := c.(type) {
	case aborter:
		c.Abort()
	case *net.TCPConn:
		c.SetLinger(0)
		c.Close()
	default:
		c.Close()
	}
}

// broken reports whether err is a connection failing, not one ending
// (io.Copy passes on the io.EOF of a WriterTo such as a smux stream) or
// being closed here.
func broken(err error) bool {
	return err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe)
}

// Join copies data in both directions between a and b until both
// directions finish or ctx is cancelled, then closes both connections. a
// is the side that asked for the connection and b the side that answers.
//
// When one side has finished sending, the other is told so if it can be:
// its write side is closed, and it may go on sending. A stream inside a
// tunnel cannot be told: it has no way to say "nothing more from here"
// short of ending. Then
//
//   - if it is the asking side that finished, b is left as it is and the
//     answer is waited for, for as long as it keeps coming and through
//     Quiet of silence. Ending b there would throw the answer away, and
//     a program that sends its request and says at once that it has no
//     more to send would get nothing back;
//   - if it is the answering side that finished, a is closed, which ends
//     both directions: it is how the asking side learns that the answer
//     is complete.
//
// When a side fails rather than finishes (a read or a write comes back
// with an error), both are ended as failed (abort), so that neither takes
// what it got for all there was.
//
// What either has to say may wait for its turn in a tunnel, which is told how much more there is
// behind it (Backed).
func Join(ctx context.Context, a, b net.Conn) error { return join(ctx, a, b, Quiet, 0, nil, false) }

// JoinApp is Join for an application's connection to port: on some, what it had not said yet
// when it closed it may be dropped (EndsWhole).
func JoinApp(ctx context.Context, a, b net.Conn, port uint16) error {
	return join(ctx, a, b, Quiet, 0, nil, EndsWhole(port))
}

// JoinIdle is Join that also ends the connection when nothing has gone
// either way for idle: an application's connection left open and unused,
// which a server with many users would otherwise keep, a socket on each
// side, for as long as the application cares to. 0 is Join.
func JoinIdle(ctx context.Context, a, b net.Conn, idle time.Duration) error {
	return join(ctx, a, b, Quiet, idle, nil, false)
}

// JoinLooking is JoinIdle that shows look what a sends first, a piece at a time
// and each before it goes to b, for as long as look says that it wants more. An
// error of look's ends both as failed, and the piece it was shown does not go to
// b. Nil has nothing shown.
func JoinLooking(ctx context.Context, a, b net.Conn, idle time.Duration, look func(p []byte) (more bool, err error)) error {
	return join(ctx, a, b, Quiet, idle, look, false)
}

func join(ctx context.Context, a, b net.Conn, quiet, idle time.Duration, look func(p []byte) (more bool, err error), dropped bool) error {
	back(b, a, dropped)
	back(a, b, false)
	var (
		wg   sync.WaitGroup
		once sync.Once
		err  error
	)
	record := func(e error) {
		if broken(e) {
			once.Do(func() { err = e })
		}
	}

	stop := context.AfterFunc(ctx, func() {
		a.Close()
		b.Close()
	})
	defer stop()

	// When b cannot be told that a has finished, the time b was last
	// heard from is kept, to know how long it has been silent.
	var (
		toA   io.Writer = a
		heard atomic.Int64
	)
	if _, ok := b.(halfCloser); !ok {
		toA = &noted{w: a, at: &heard}
	}
	var toB io.Writer = b
	if idle > 0 {
		var moved atomic.Int64
		moved.Store(time.Now().UnixNano())
		toA, toB = &noted{w: toA, at: &moved}, &noted{w: b, at: &moved}
		defer idleWatch.add(&idleEntry{moved: &moved, idle: idle, a: a, b: b})()
	}
	if look != nil {
		toB = &shown{w: toB, look: look}
	}
	answered := make(chan struct{})

	wg.Add(1)
	go func() { // the answer: b to a
		defer wg.Done()
		defer close(answered)
		_, e := copyOut(toA, b)
		record(e)
		if broken(e) {
			abort(a)
			abort(b)
			return
		}
		if hc, ok := a.(halfCloser); ok {
			record(hc.CloseWrite())
		} else {
			a.Close()
		}
	}()
	func() { // what is asked: a to b, here, a goroutine fewer for each
		_, e := copyOut(toB, a)
		record(e)
		if broken(e) {
			abort(a)
			abort(b)
			return
		}
		if hc, ok := b.(halfCloser); ok {
			record(hc.CloseWrite())
			return
		}
		if e == nil {
			// a has finished and b cannot be told. Its answer may
			// still be on the way.
			silence(answered, &heard, quiet)
		}
		b.Close()
	}()
	wg.Wait()

	a.Close()
	b.Close()
	return err
}

// copyOut copies src to dst as io.Copy does, but from a TCP socket it
// waits for something to read before it takes a buffer to read it into,
// from a pool (where the system lets it see that, waitReadable): a
// connection that is open and unused then holds no buffer, where
// io.Copy's own would be 32 KB for each such connection of a server with
// many users.
func copyOut(dst io.Writer, src net.Conn) (int64, error) {
	// A socket itself, and nothing that wraps one: a wrapper may hold
	// what it read already, which looking at the socket would not see.
	tc, ok := src.(*net.TCPConn)
	if !ok || !canWaitReadable {
		return io.Copy(dst, src)
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return io.Copy(dst, src)
	}
	var n int64
	for {
		if err := waitReadable(raw); err != nil {
			return n, err
		}
		buf := copyBuffers.Get().(*[]byte)
		r, rerr := src.Read(*buf)
		if r > 0 {
			w, werr := dst.Write((*buf)[:r])
			n += int64(w)
			if werr == nil && w < r {
				werr = io.ErrShortWrite
			}
			if werr != nil {
				copyBuffers.Put(buf)
				return n, werr
			}
		}
		copyBuffers.Put(buf)
		if rerr != nil {
			if rerr == io.EOF {
				return n, nil
			}
			return n, rerr
		}
	}
}

// idleWatch ends the joined connections that went unused for longer than
// they may: one goroutine for all of them, where one each would cost a
// server with many users a stack for each connection.
var idleWatch = &idleWatcher{entries: map[*idleEntry]struct{}{}}

type idleEntry struct {
	moved *atomic.Int64
	idle  time.Duration
	a, b  net.Conn
}

type idleWatcher struct {
	mu      sync.Mutex
	entries map[*idleEntry]struct{}
	running bool
}

// idleTick is how often the watcher looks.
const idleTick = 200 * time.Millisecond

// add watches e until the function it returns is called.
func (w *idleWatcher) add(e *idleEntry) func() {
	w.mu.Lock()
	w.entries[e] = struct{}{}
	if !w.running {
		w.running = true
		go w.run()
	}
	w.mu.Unlock()
	return func() {
		w.mu.Lock()
		delete(w.entries, e)
		w.mu.Unlock()
	}
}

func (w *idleWatcher) run() {
	tick := time.NewTicker(idleTick)
	defer tick.Stop()
	var ended []*idleEntry
	for range tick.C {
		now := time.Now().UnixNano()
		w.mu.Lock()
		if len(w.entries) == 0 {
			w.running = false
			w.mu.Unlock()
			return
		}
		for e := range w.entries {
			if time.Duration(now-e.moved.Load()) >= e.idle {
				delete(w.entries, e)
				ended = append(ended, e)
			}
		}
		w.mu.Unlock()
		for _, e := range ended {
			e.a.Close()
			e.b.Close()
		}
		clear(ended)
		ended = ended[:0]
	}
}

// copyBuffers are copyOut's buffers.
var copyBuffers = sync.Pool{New: func() any {
	b := make([]byte, 32<<10)
	return &b
}}

// noted is a writer that keeps the time of the last write.
type noted struct {
	w  io.Writer
	at *atomic.Int64
}

func (n *noted) Write(p []byte) (int, error) {
	n.at.Store(time.Now().UnixNano())
	return n.w.Write(p)
}

// shown is a writer that shows look what is written first.
type shown struct {
	w    io.Writer
	look func(p []byte) (more bool, err error)
}

func (s *shown) Write(p []byte) (int, error) {
	if s.look != nil {
		more, err := s.look(p)
		if err != nil {
			return 0, err
		}
		if !more {
			s.look = nil
		}
	}
	return s.w.Write(p)
}

// silence returns when done is closed, or when nothing has been heard for
// quiet, counted from now or from the time in heard if that is later.
func silence(done <-chan struct{}, heard *atomic.Int64, quiet time.Duration) {
	from := time.Now()
	timer := time.NewTimer(quiet)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-timer.C:
			last := from
			if at := time.Unix(0, heard.Load()); at.After(last) {
				last = at
			}
			left := quiet - time.Since(last)
			if left <= 0 {
				return
			}
			timer.Reset(left)
		}
	}
}
