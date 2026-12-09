// SPDX-License-Identifier: AGPL-3.0-or-later

package e2e

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/socks5"
	"github.com/iprodev/novracore/internal/transport"
)

// startOrigin runs a TCP server on loopback that hands each connection to
// serve, and closes it afterwards.
func startOrigin(t *testing.T, serve func(*net.TCPConn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(60 * time.Second))
				serve(conn.(*net.TCPConn))
			}()
		}
	}()
	return ln.Addr().String()
}

// throughProxy connects to origin through the SOCKS5 proxy.
func throughProxy(t *testing.T, ctx context.Context, proxy, origin string) *net.TCPConn {
	t.Helper()
	dst, err := transport.ParseAddress(origin)
	if err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	if err := socks5.Connect(conn, dst); err != nil {
		t.Fatalf("CONNECT through the tunnel: %v", err)
	}
	return conn.(*net.TCPConn)
}

// endsGoThrough sees that each end of a connection through the tunnel
// reaches the other side as TCP has it: that one side has finished
// sending, while the other may go on; and that a side failed, which is
// not taken for an end.
func endsGoThrough(t *testing.T, ctx context.Context, proxy string) {
	t.Helper()

	// A destination that answers only once the request has ended, as a
	// program does that reads to the end.
	toTheEnd := startOrigin(t, func(c *net.TCPConn) {
		request, err := io.ReadAll(c)
		if err == nil {
			fmt.Fprintf(c, "%d bytes, to the end", len(request))
		}
	})
	conn := throughProxy(t, ctx, proxy, toTheEnd)
	conn.Write(bytes.Repeat([]byte("r"), 10000))
	conn.CloseWrite()
	if got, err := io.ReadAll(conn); string(got) != "10000 bytes, to the end" || err != nil {
		t.Errorf("a destination that reads to the end of the request answered %q, %v", got, err)
	}

	// A destination that finishes first, and is still sent to.
	heard := make(chan string, 1)
	speaksFirst := startOrigin(t, func(c *net.TCPConn) {
		c.Write([]byte("hello"))
		c.CloseWrite()
		request, _ := io.ReadAll(c)
		heard <- string(request)
	})
	conn = throughProxy(t, ctx, proxy, speaksFirst)
	if got, err := io.ReadAll(conn); string(got) != "hello" || err != nil {
		t.Errorf("from a destination that finished first: %q, %v", got, err)
	}
	conn.Write([]byte("after your end"))
	conn.CloseWrite()
	select {
	case got := <-heard:
		if got != "after your end" {
			t.Errorf("a destination that finished first heard %q", got)
		}
	case <-time.After(30 * time.Second):
		t.Error("a destination that finished first heard nothing after")
	}

	// A destination that fails halfway through its answer.
	body := bytes.Repeat([]byte("a"), 64<<10)
	failing := startOrigin(t, func(c *net.TCPConn) {
		c.Write(body)
		time.Sleep(300 * time.Millisecond) // what was sent is in
		c.SetLinger(0)                     // a reset
	})
	conn = throughProxy(t, ctx, proxy, failing)
	if got, err := io.ReadAll(conn); err == nil {
		t.Errorf("a destination that failed after %d bytes came through as an end, with %d", len(body), len(got))
	}
}
