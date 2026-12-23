// SPDX-License-Identifier: AGPL-3.0-or-later

package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// tapped passes TCP connections on to a target, and keeps what each client
// sent first.
type tapped struct {
	ln    net.Listener
	mu    sync.Mutex
	first [][]byte
}

func newTapped(t *testing.T, target string) *tapped {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tp := &tapped{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer s.Close()
				go io.Copy(c, s)
				buf := make([]byte, 64<<10)
				n, err := c.Read(buf)
				if err != nil {
					return
				}
				tp.mu.Lock()
				tp.first = append(tp.first, bytes.Clone(buf[:n]))
				tp.mu.Unlock()
				s.Write(buf[:n])
				io.Copy(s, c)
			}()
		}
	}()
	return tp
}

// The scrambled way: the link has it behind the others that are not over
// DNS; it carries the session; and whoever does not hold the secret gets no
// answer, and is not closed at once either.
func TestScrambled(t *testing.T) {
	port := freePort(t, false)
	at := fmt.Sprintf("127.0.0.1:%d", port)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append([]Inbound{{Type: InboundScrambled, Listen: at, Address: at, Secret: "a-long-enough-secret"}}, f.Inbounds...)
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	place, over := -1, 0
	for i, c := range p.Chains {
		switch {
		case c.Session.Type == "scrambled":
			place = i
		case !c.OverDNS():
			over++
			if place >= 0 {
				t.Errorf("%s comes after the scrambled way", c.Stages())
			}
		}
	}
	if place < 1 || over == 0 {
		t.Fatalf("the scrambled way is chain %d of %d", place, len(p.Chains))
	}

	tap := newTapped(t, at)
	way := withOptions(t, p.Chains[place], func(o map[string]any) {
		if o["server"] != at || o["secret"] != "a-long-enough-secret" {
			t.Errorf("the scrambled chain: %v", o)
		}
		o["server"] = tap.ln.Addr().String()
	})
	dest, body := payloadServer(t, 3<<20)
	ch, err := build(t, way, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := fetch(t, ch, dest.URL)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("fetched %d bytes, %v", len(got), err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if a, err := ch.Stages()[0].(accounter).Account(ctx); err != nil || a.Name != "alice" {
		t.Errorf("alice's account: %+v, %v", a, err)
	}
	ch.Close()

	other := withOptions(t, p.Chains[place], func(o map[string]any) { o["secret"] = "another-long-enough-secret" })
	if ch, err := build(t, other, time.Second); err == nil {
		ch.Close()
		t.Error("another secret was let in")
	}
	tap.mu.Lock()
	first := tap.first[0]
	tap.mu.Unlock()
	if len(first) < 100 {
		t.Errorf("the first packet has %d bytes", len(first))
	}

	// What a stranger says, whatever it is, is not answered; nor is what a
	// client said first, sent again, or sent when its clock is too far off.
	now := time.Now()
	x := newScrambledInbound(Inbound{Secret: "a-long-enough-secret"}, ts.live.cfg, ts.handle, func() time.Time { return now }, ts.log)
	x.silence = [2]time.Duration{1500 * time.Millisecond, 1600 * time.Millisecond}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	sctx, stop := context.WithCancel(context.Background())
	served := make(chan struct{})
	go func() { x.serve(sctx, ln); close(served) }()
	defer func() { stop(); <-served }()
	random := make([]byte, 4000)
	rand.Read(random)
	say := func(p []byte) (n int, err error, took time.Duration) {
		conn, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		began := time.Now()
		conn.SetDeadline(began.Add(5 * time.Second))
		conn.Write(p)
		n, err = conn.Read(make([]byte, 100))
		return n, err, time.Since(began)
	}
	// The first time, the client's own first packets are answered.
	tap.mu.Lock()
	whole := tap.first[0]
	tap.mu.Unlock()
	if !x.fresh(whole[:12], now) || x.fresh(whole[:12], now) {
		t.Error("a first packet is not taken once")
	}
	if off := scrambledWindow + time.Minute; x.fresh([]byte("another one."), now.Add(off)) || x.fresh([]byte("another one."), now.Add(-off)) {
		t.Error("a clock too far off is taken")
	}
	for what, p := range map[string][]byte{
		"a client's first packet sent again": whole,
		"random bytes":                       random,
		"a web request":                      []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"a TLS hello":                        append([]byte{0x16, 3, 1, 2, 0, 1, 0, 1, 0xfc, 3, 3}, bytes.Repeat([]byte{0x5a}, 508)...),
		"part of a client's first packet":    first[:60],
		"nothing":                            nil,
	} {
		if n, err, took := say(p); n != 0 || !errors.Is(err, io.EOF) || took < time.Second {
			t.Errorf("%s: %d bytes and %v after %v", what, n, err, took.Round(time.Millisecond))
		}
	}
}

// One is added on a port of its own, at random, with a secret, which can be
// made anew.
func TestAddingAScrambledWay(t *testing.T) {
	f := &File{Address: "203.0.113.7", Exit: Exit{}}
	ports := map[string]bool{}
	for range 6 {
		in, err := NewWay(f, WaySpec{Type: "scrambled"})
		if err != nil {
			t.Fatal(err)
		}
		ports[in.Listen] = true
		if len(in.Secret) < 32 || !strings.HasPrefix(in.Address, "203.0.113.7:") {
			t.Errorf("%+v", in)
		}
		before := in.Secret
		ChangeWayRequest{NewSecret: true}.edit(&in)
		if in.Secret == before {
			t.Error("the secret was not made anew")
		}
		alice, _ := NewUser("alice")
		if err := (&File{Address: "203.0.113.7", Inbounds: []Inbound{in}, Users: []User{alice}}).Validate(); err != nil {
			t.Error(err)
		}
		in.Secret = "short"
		if err := (&File{Address: "203.0.113.7", Inbounds: []Inbound{in}, Users: []User{alice}}).Validate(); err == nil {
			t.Error("a short secret was taken")
		}
	}
	if len(ports) < 5 {
		t.Errorf("six ways on %d ports", len(ports))
	}
}
