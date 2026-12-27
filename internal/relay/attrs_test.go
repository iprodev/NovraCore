// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// Where a rule asks what a request says it is decided once the whole of its head is there;
// and what was read goes on as it was, with all that follows.
func TestWhatARequestSays(t *testing.T) {
	head := []string{"POST /form HTTP/1.1\r\nHost: www.example.com\r\nX-Kind", ": big\r\nContent-Length: 4\r\n", "\r\nbo", "dy"}
	for _, asks := range []bool{false, true} {
		dst, got := tcpKeeper(t)
		r := &byName{names: true, attrs: asks}
		stream := serve(t, &Server{Policy: Policy{AllowPrivate: true}, Route: r})
		stream.SetDeadline(time.Now().Add(10 * time.Second))
		if err := Connect(stream, dst); err != nil {
			t.Fatal(err)
		}
		for i, piece := range head {
			if i > 0 {
				time.Sleep(20 * time.Millisecond)
			}
			io.WriteString(stream, piece)
		}
		stream.Close()
		if s := <-got; s != strings.Join(head, "") {
			t.Errorf("asks %v: the far side got %q", asks, s)
		}
		want := `tcp "www.example.com" "http"`
		if asks {
			want += "|map[:method:POST :path:/form content-length:4 host:www.example.com x-kind:big]"
		}
		if said := strings.Join(r.said(), "|"); said != want {
			t.Errorf("asks %v: the router was asked\n%s\nwant\n%s", asks, said, want)
		}
	}
}

// A server that speaks first is waited for no longer than what an application says is, and
// only where a rule asks: a port no such rule is for is not held.
func TestAServerThatSpeaksFirst(t *testing.T) {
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
			io.WriteString(c, "220 hello\r\n")
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	dst, _ := transport.ParseAddress(ln.Addr().String())
	for asks, least := range map[bool]time.Duration{false: 0, true: sniffWait} {
		stream := serve(t, &Server{Policy: Policy{AllowPrivate: true}, Route: &byName{attrs: asks}})
		stream.SetDeadline(time.Now().Add(5 * time.Second))
		began := time.Now()
		if err := Connect(stream, dst); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 11)
		if _, err := io.ReadFull(stream, b); err != nil || string(b) != "220 hello\r\n" {
			t.Errorf("asks %v: %q, %v", asks, b, err)
		}
		if took := time.Since(began); took < least || took > least+200*time.Millisecond {
			t.Errorf("asks %v: it took %v", asks, took)
		}
	}
}
