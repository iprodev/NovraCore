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
func Join(ctx context.Context, a, b net.Conn) error { return join(ctx, a, b, Quiet) }

func join(ctx context.Context, a, b net.Conn, quiet time.Duration) error {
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
	answered := make(chan struct{})

	wg.Add(2)
	go func() { // the answer: b to a
		defer wg.Done()
		defer close(answered)
		_, e := io.Copy(toA, b)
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
	go func() { // what is asked: a to b
		defer wg.Done()
		_, e := io.Copy(b, a)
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

// noted is a writer that keeps the time of the last write.
type noted struct {
	w  io.Writer
	at *atomic.Int64
}

func (n *noted) Write(p []byte) (int, error) {
	n.at.Store(time.Now().UnixNano())
	return n.w.Write(p)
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
