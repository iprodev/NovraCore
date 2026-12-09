// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// framedPair returns two framed connections over a stream that cannot be
// half closed, as a stream in a tunnel cannot, and the two ends of that
// stream.
func framedPair(t *testing.T) (a, b *FramedConn, streamA, streamB net.Conn) {
	t.Helper()
	streamA, streamB = net.Pipe()
	t.Cleanup(func() { streamA.Close(); streamB.Close() })
	return NewFramedConn(streamA), NewFramedConn(streamB), streamA, streamB
}

func readAll(t *testing.T, r io.Reader) (string, error) {
	t.Helper()
	got, err := io.ReadAll(r)
	return string(got), err
}

// Each side says when it has finished sending and is heard after that:
// a request, its end, and an answer that comes only then.
func TestFramedConnHalfCloses(t *testing.T) {
	a, b, _, _ := framedPair(t)
	go func() {
		a.Write([]byte("request"))
		a.CloseWrite()
	}()
	if got, err := readAll(t, b); got != "request" || err != nil {
		t.Fatalf("read %q, %v", got, err)
	}
	// b has heard the end, and is still heard itself.
	go func() {
		b.Write([]byte("an answer, after the end of the request"))
		b.CloseWrite()
	}()
	if got, err := readAll(t, a); got != "an answer, after the end of the request" || err != nil {
		t.Fatalf("read %q, %v", got, err)
	}
	if _, err := a.Write([]byte("more")); err == nil {
		t.Error("a wrote after it had finished")
	}
	if err := a.CloseWrite(); err != nil {
		t.Errorf("finishing twice: %v", err)
	}
	if n, err := a.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Errorf("reading after the end: %d, %v", n, err)
	}
}

// What is written comes out as it went in, however large the writes and
// however small the reads.
func TestFramedConnCarriesAnything(t *testing.T) {
	a, b, _, _ := framedPair(t)
	want := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 000 bytes: frames of the most
	go func() {
		a.Write(want[:1])
		a.Write(want[1:200000])
		a.Write(want[200000:])
		a.CloseWrite()
	}()
	var got []byte
	buf := make([]byte, 7)
	for {
		n, err := b.Read(buf)
		got = append(got, buf[:n]...)
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%d bytes came out of %d", len(got), len(want))
	}
	if n, err := b.Read(nil); n != 0 || err != nil {
		t.Errorf("an empty read: %d, %v", n, err)
	}
}

// A stream that ends before the far side said it had finished was broken
// off, and the reader is told so: never an end, even with all frames in.
func TestFramedConnBrokenOff(t *testing.T) {
	// In the middle of a frame.
	a, b, streamA, _ := framedPair(t)
	go func() {
		streamA.Write([]byte{0, 10, 'h', 'a', 'l', 'f'})
		streamA.Close()
	}()
	got, err := readAll(t, b)
	if got != "half" || !errors.Is(err, ErrBrokenOff) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("a frame cut short: %q, %v", got, err)
	}

	// Between frames, as when the far side aborts.
	a, b, _, _ = framedPair(t)
	go func() {
		a.Write([]byte("whole"))
		a.Abort()
	}()
	if got, err := readAll(t, b); got != "whole" || !errors.Is(err, ErrBrokenOff) {
		t.Errorf("aborted: %q, %v", got, err)
	}
	// io.Copy, which Join copies with, passes it on as an error.
	a, b, _, _ = framedPair(t)
	go func() { a.Write([]byte("x")); a.Abort() }()
	if _, err := io.Copy(io.Discard, b); !errors.Is(err, ErrBrokenOff) {
		t.Errorf("io.Copy of an aborted connection: %v", err)
	}

	// Closing is an end, as closing a TCP socket is.
	a, b, _, _ = framedPair(t)
	go func() { a.Write([]byte("all")); a.Close() }()
	if got, err := readAll(t, b); got != "all" || err != nil {
		t.Errorf("closed: %q, %v", got, err)
	}
	// What closed here and is read from says closed, not broken off.
	if _, err := a.Read(make([]byte, 1)); errors.Is(err, ErrBrokenOff) {
		t.Errorf("reading a connection closed here: %v", err)
	}
}

// A deadline that passes is a timeout, not a break, and the connection
// goes on after it; a head that comes a byte at a time is read whole.
func TestFramedConnDeadlinesAndSmallReads(t *testing.T) {
	a, b, _, _ := framedPair(t)
	b.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, err := b.Read(make([]byte, 4))
	var timeout net.Error
	if !errors.As(err, &timeout) || !timeout.Timeout() || errors.Is(err, ErrBrokenOff) {
		t.Fatalf("a read past its deadline: %v", err)
	}
	b.SetReadDeadline(time.Time{})
	go func() { a.Write([]byte("after")); a.CloseWrite() }()
	if got, err := readAll(t, b); got != "after" || err != nil {
		t.Errorf("after a timeout: %q, %v", got, err)
	}

	// A byte at a time.
	_, _, streamA2, streamB2 := framedPair(t)
	trickle := NewFramedConn(oneByte{streamB2})
	go func() {
		streamA2.Write([]byte{0, 3, 'a', 'b', 'c', 0, 2, 'd', 'e', 0, 0})
	}()
	if got, err := readAll(t, trickle); got != "abcde" || err != nil {
		t.Errorf("a byte at a time: %q, %v", got, err)
	}
}

// oneByte reads a byte at a time.
type oneByte struct{ net.Conn }

func (o oneByte) Read(p []byte) (int, error) { return o.Conn.Read(p[:min(1, len(p))]) }

// Closing does not wait long for a far side that reads nothing, nor for a
// write that is stuck on it.
func TestFramedConnClosesWithoutTheFarSide(t *testing.T) {
	a, _, _, _ := framedPair(t)
	stuck := make(chan error, 1)
	go func() {
		_, err := a.Write([]byte("nobody reads this"))
		stuck <- err
	}()
	time.Sleep(20 * time.Millisecond)
	began := time.Now()
	a.Close()
	if took := time.Since(began); took > closeLinger+time.Second {
		t.Errorf("closing took %v", took)
	}
	select {
	case err := <-stuck:
		if err == nil {
			t.Error("a write nobody read succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Error("the stuck write is still stuck")
	}
	if err := a.Close(); err != nil {
		t.Errorf("closing twice: %v", err)
	}
}

// The server, asked for a framed connection, passes each end on: the
// destination is told that the request is complete and answers only then,
// as a program reading to the end does; and a destination that fails
// halfway is passed on as a break.
func TestServerFramed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				request, _ := io.ReadAll(c) // to the end of the request
				if string(request) == "fail" {
					c.Write([]byte("part of"))
					time.Sleep(100 * time.Millisecond) // what was sent is in
					c.(*net.TCPConn).SetLinger(0)      // a reset
					return
				}
				c.Write([]byte("heard " + strings.ToUpper(string(request))))
			}()
		}
	}()
	target, _ := transport.ParseAddress(ln.Addr().String())
	ask := func(request string) (string, error) {
		t.Helper()
		stream := serve(t, &Server{Policy: Policy{AllowPrivate: true}})
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		if err := ConnectFramed(stream, target); err != nil {
			t.Fatalf("ConnectFramed: %v", err)
		}
		conn := NewFramedConn(stream)
		conn.Write([]byte(request))
		conn.CloseWrite()
		return readAll(t, conn)
	}
	if got, err := ask("all of it"); got != "heard ALL OF IT" || err != nil {
		t.Errorf("the answer to a request that ended: %q, %v", got, err)
	}
	if got, err := ask("fail"); got != "part of" || !errors.Is(err, ErrBrokenOff) {
		t.Errorf("a destination that failed halfway: %q, %v", got, err)
	}

	// A server that does not know framed connections says so in a way
	// the client can tell (the exit then asks the old way).
	var old bytes.Buffer
	WriteRequest(&old, 9, target)
	if _, _, err := ReadRequest(&old); transport.CodeOf(err) != transport.DialCommandNotSupported {
		t.Errorf("an unknown command: %v", err)
	}
}
