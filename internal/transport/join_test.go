// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// tcpPair returns the two ends of a loopback TCP connection, which supports
// half-close.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return c, <-accepted
}

func TestJoinCopiesBothWaysAndHalfCloses(t *testing.T) {
	clientApp, clientSide := tcpPair(t)
	serverSide, serverApp := tcpPair(t)

	done := make(chan error, 1)
	go func() { done <- Join(context.Background(), clientSide, serverSide) }()

	if _, err := clientApp.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	clientApp.(*net.TCPConn).CloseWrite()

	got, err := io.ReadAll(serverApp)
	if err != nil || string(got) != "request" {
		t.Fatalf("server read %q, %v", got, err)
	}
	// The client half-closed; the server can still answer.
	if _, err := serverApp.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	serverApp.Close()

	got, err = io.ReadAll(clientApp)
	if err != nil || string(got) != "response" {
		t.Fatalf("client read %q, %v", got, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Join: %v", err)
	}
}

// stream is a connection that cannot be half closed, as a stream inside a
// tunnel is.
type stream struct{ net.Conn }

// A program that sends its request and says at once that it has no more
// to send still gets its answer, when the answering side is a stream that
// cannot be told so.
func TestJoinKeepsTheAnswerWhenTheAskingSideFinishesFirst(t *testing.T) {
	clientApp, clientSide := tcpPair(t)
	serverSide, serverApp := tcpPair(t)

	done := make(chan error, 1)
	go func() { done <- join(context.Background(), clientSide, stream{serverSide}, time.Minute, 0, nil, false) }()

	if _, err := clientApp.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	clientApp.(*net.TCPConn).CloseWrite()

	got := make([]byte, len("request"))
	if _, err := io.ReadFull(serverApp, got); err != nil || string(got) != "request" {
		t.Fatalf("server read %q, %v", got, err)
	}
	// Long enough for the client's end of sending to have been seen.
	time.Sleep(100 * time.Millisecond)
	if _, err := serverApp.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	serverApp.Close()

	answer, err := io.ReadAll(clientApp)
	if err != nil || string(answer) != "response" {
		t.Fatalf("client read %q, %v", answer, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("Join: %v", err)
	}
}

// An answer that keeps coming is waited for, however long it takes; one
// that has stopped is given up on.
func TestJoinGivesUpOnAnAnswerThatWentSilent(t *testing.T) {
	clientApp, clientSide := tcpPair(t)
	serverSide, serverApp := tcpPair(t)
	defer serverApp.Close()

	const quiet = 300 * time.Millisecond
	done := make(chan error, 1)
	start := time.Now()
	go func() { done <- join(context.Background(), clientSide, stream{serverSide}, quiet, 0, nil, false) }()

	clientApp.Write([]byte("request"))
	clientApp.(*net.TCPConn).CloseWrite()

	// Six parts, each within the time allowed, together twice as long.
	go func() {
		for range 6 {
			time.Sleep(quiet / 3)
			serverApp.Write([]byte("part "))
		}
	}()
	answer, err := io.ReadAll(clientApp)
	if err != nil || string(answer) != "part part part part part part " {
		t.Fatalf("client read %q, %v", answer, err)
	}
	if took := time.Since(start); took < 3*quiet || took > 10*quiet {
		t.Fatalf("given up on after %v, with %v of silence allowed", took, quiet)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Join: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Join did not return")
	}
}

// When the answering side has finished and the asking side is a stream
// that cannot be told so, the stream is ended: it is how the far end
// learns that the answer is complete.
func TestJoinEndsAStreamWhenItsAnswerIsComplete(t *testing.T) {
	clientApp, clientSide := tcpPair(t)
	serverSide, serverApp := tcpPair(t)

	done := make(chan error, 1)
	go func() { done <- join(context.Background(), stream{clientSide}, serverSide, time.Minute, 0, nil, false) }()

	serverApp.Write([]byte("response"))
	serverApp.(*net.TCPConn).CloseWrite()

	answer, err := io.ReadAll(clientApp)
	if err != nil || string(answer) != "response" {
		t.Fatalf("client read %q, %v", answer, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Join: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Join did not return")
	}
	serverApp.Close()
}

// A side that fails, rather than finishes, is passed on as a failure:
// the other side is reset, and does not take what it got for all there
// was. A reset going the other way is passed on as well.
func TestJoinPassesAFailureOn(t *testing.T) {
	for _, from := range []string{"the answering side", "the asking side"} {
		t.Run(from, func(t *testing.T) {
			clientApp, clientSide := tcpPair(t)
			serverSide, serverApp := tcpPair(t)
			done := make(chan error, 1)
			go func() { done <- Join(context.Background(), clientSide, serverSide) }()

			failing, other := serverApp, clientApp
			if from == "the asking side" {
				failing, other = clientApp, serverApp
			}
			failing.Write([]byte("part of it"))
			time.Sleep(100 * time.Millisecond) // what was sent is in
			failing.(*net.TCPConn).SetLinger(0)
			failing.Close()

			other.SetDeadline(time.Now().Add(5 * time.Second))
			got, err := io.ReadAll(other)
			if string(got) != "part of it" || err == nil {
				t.Errorf("the other side read %q, %v: a failure taken for an end", got, err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Error("Join says nothing failed")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Join did not return")
			}
		})
	}
}

func TestJoinStopsOnCancel(t *testing.T) {
	a, _ := net.Pipe()
	b, _ := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Join(ctx, a, b) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Join did not return after cancel")
	}
}

// A connection left unused is ended after idle, both sides; one in use is
// not, however long it lasts.
func TestJoinIdle(t *testing.T) {
	for _, used := range []bool{false, true} {
		app, appSide := net.Pipe()
		far, farSide := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- JoinIdle(context.Background(), appSide, farSide, 300*time.Millisecond) }()
		go io.Copy(io.Discard, far)
		stop := make(chan struct{})
		if used {
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(50 * time.Millisecond):
						app.Write([]byte("x"))
					}
				}
			}()
		}
		select {
		case <-done:
			if used {
				t.Error("a connection in use was ended")
			}
		case <-time.After(1200 * time.Millisecond):
			if !used {
				t.Error("an unused connection was not ended")
			}
		}
		close(stop)
		app.Close()
		far.Close()
		if used {
			<-done
		}
	}
}

// What the asking side sends first is shown before it goes on, for as long as it is
// asked for, and nothing after; what is refused does not go on, and both sides are
// told that the connection failed.
func TestJoinLooking(t *testing.T) {
	clientApp, clientSide := tcpPair(t)
	serverSide, serverApp := tcpPair(t)
	var seen []string
	done := make(chan error, 1)
	go func() {
		done <- JoinLooking(context.Background(), clientSide, serverSide, time.Minute, func(p []byte) (bool, error) {
			seen = append(seen, string(p))
			return len(seen) < 2, nil
		})
	}()
	buf := make([]byte, 16)
	for _, part := range []string{"one", "two", "three"} {
		clientApp.Write([]byte(part))
		serverApp.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, err := serverApp.Read(buf); err != nil || string(buf[:n]) != part {
			t.Fatalf("%q came as %q, %v", part, buf[:n], err)
		}
	}
	serverApp.Write([]byte("answer"))
	clientApp.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := clientApp.Read(buf); err != nil || string(buf[:n]) != "answer" {
		t.Fatalf("the answer came as %q, %v", buf[:n], err)
	}
	clientApp.Close()
	serverApp.Close()
	if err := <-done; err != nil {
		t.Errorf("JoinLooking: %v", err)
	}
	if len(seen) != 2 || seen[0] != "one" || seen[1] != "two" {
		t.Errorf("shown: %q", seen)
	}

	clientApp, clientSide = tcpPair(t)
	serverSide, serverApp = tcpPair(t)
	no := errors.New("no")
	go func() {
		done <- JoinLooking(context.Background(), clientSide, serverSide, 0, func(p []byte) (bool, error) { return false, no })
	}()
	clientApp.Write([]byte("refused"))
	serverApp.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := serverApp.Read(buf); n != 0 || err == nil || errors.Is(err, io.EOF) {
		t.Errorf("the far side got %q, %v; want a reset", buf[:n], err)
	}
	clientApp.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := clientApp.Read(buf); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("the asking side was told %v, want a reset", err)
	}
	if err := <-done; !errors.Is(err, no) {
		t.Errorf("JoinLooking: %v", err)
	}
}
