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
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/config"
)

// tapped passes TCP connections on to a target, and keeps what each client
// sent before it was answered.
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
				tp.mu.Lock()
				i, answered := len(tp.first), false
				tp.first = append(tp.first, nil)
				tp.mu.Unlock()
				go func() {
					b := make([]byte, 1)
					if _, err := io.ReadFull(s, b); err != nil {
						return
					}
					tp.mu.Lock()
					answered = true
					tp.mu.Unlock()
					c.Write(b)
					io.Copy(c, s)
				}()
				for buf := make([]byte, 64<<10); ; {
					n, err := c.Read(buf)
					tp.mu.Lock()
					if !answered {
						tp.first[i] = append(tp.first[i], buf[:n]...)
					}
					tp.mu.Unlock()
					if _, werr := s.Write(buf[:n]); err != nil || werr != nil {
						return
					}
				}
			}()
		}
	}()
	return tp
}

// The scrambled way, in both its forms: the link has them behind the others
// that are not over DNS; each carries the session, over the one port; and
// whoever does not hold the secret gets no answer, and is not closed at once
// either.
func TestScrambled(t *testing.T) {
	port := freePort(t, false)
	at := fmt.Sprintf("127.0.0.1:%d", port)
	ts := startServer(t, func(f *File) {
		f.Inbounds = append([]Inbound{{Type: InboundScrambled, Listen: at, Address: at, Secret: "a-long-enough-secret",
			Forms: []string{config.FormWhole, config.FormUneven}}}, f.Inbounds...)
	})
	link, err := ts.UserLink("alice")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := config.DecodeLink(link)
	var places []int
	over := 0
	for i, c := range p.Chains {
		switch {
		case c.Session.Type == "scrambled":
			places = append(places, i)
		case !c.OverDNS():
			over++
			if len(places) > 0 {
				t.Errorf("%s comes after the scrambled way", c.Stages())
			}
		}
	}
	if len(places) != 2 || places[0] < 1 || over == 0 {
		t.Fatalf("the scrambled way is chains %v of %d", places, len(p.Chains))
	}
	for i, form := range []string{"", config.FormUneven} {
		c := p.Chains[places[i]]
		if got := c.Session.Form(); got != form {
			t.Errorf("scrambled chain %d is of form %q, not %q", i, got, form)
		}
		t.Run("form "+form, func(t *testing.T) { scrambledIn(t, ts, at, c) })
	}
}

// scrambledIn tries c, the chain of a form of ts's scrambled way, at at.
func scrambledIn(t *testing.T, ts *testServer, at string, c config.Chain) {
	tap := newTapped(t, at)
	way := withOptions(t, c, func(o map[string]any) {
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

	other := withOptions(t, c, func(o map[string]any) { o["secret"] = "another-long-enough-secret" })
	if ch, err := build(t, other, time.Second); err == nil {
		ch.Close()
		t.Error("another secret was let in")
	}
	tap.mu.Lock()
	first := bytes.Clone(tap.first[0])
	tap.mu.Unlock()
	if len(first) < 100 {
		t.Errorf("the client said %d bytes first", len(first))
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
	// This one has not heard what the client said first: it answers it, once.
	if n, err, _ := say(first); n == 0 || err != nil {
		t.Errorf("what a client says first: answered with %d bytes, %v", n, err)
	}
	if off := scrambledWindow + time.Minute; x.fresh([]byte("another one."), now.Add(off)) || x.fresh([]byte("another one."), now.Add(-off)) {
		t.Error("a clock too far off is taken")
	}
	for what, p := range map[string][]byte{
		"what a client said first, sent again": first,
		"random bytes":                         random,
		"a web request":                        []byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
		"a TLS hello":                          append([]byte{0x16, 3, 1, 2, 0, 1, 0, 1, 0xfc, 3, 3}, bytes.Repeat([]byte{0x5a}, 508)...),
		"zeros":                                make([]byte, 4000),
		"part of a client's first packet":      first[:60],
		"nothing":                              nil,
	} {
		if n, err, took := say(p); n != 0 || !errors.Is(err, io.EOF) || took < time.Second {
			t.Errorf("%s: %d bytes and %v after %v", what, n, err, took.Round(time.Millisecond))
		}
	}
}

// The second form is there where it is asked for alone. Without it a link
// has one chain for the way, the first form's; with it, that same chain and
// one more, or that one alone.
func TestTheSecondFormIsOffUnlessAskedFor(t *testing.T) {
	alice, _ := NewUser("alice")
	in, err := NewWay(&File{Address: "203.0.113.7"}, WaySpec{Type: "scrambled"})
	if err != nil {
		t.Fatal(err)
	}
	links := func(forms ...string) []config.Chain {
		t.Helper()
		way := in
		// As the panel asks for it.
		ChangeWayRequest{Forms: &forms}.edit(&way)
		f := &File{Address: "203.0.113.7", Inbounds: []Inbound{way}, Users: []User{alice}}
		if err := f.Validate(); err != nil {
			t.Fatalf("%q: %v", forms, err)
		}
		p, err := UserProfile(f, make([]byte, 32), nil, nil, &alice)
		if err != nil {
			t.Fatalf("%q: %v", forms, err)
		}
		return p.Chains
	}
	first := links()
	if len(first) != 1 || first[0].Session.Form() != "" || bytes.Contains(first[0].Session.Options, []byte("first")) {
		t.Fatalf("unless asked: %d chains, %s", len(first), first[0].Session.Options)
	}
	if whole := links("whole"); !reflect.DeepEqual(whole, first) {
		t.Errorf("the first form asked for: %s", whole[0].Session.Options)
	}
	both, second := links("whole", "uneven"), links("uneven")
	if len(both) != 2 || !reflect.DeepEqual(both[:1], first) || both[1].Session.Form() != config.FormUneven {
		t.Errorf("both: %d chains, %s", len(both), both[0].Session.Options)
	}
	if len(second) != 1 || !reflect.DeepEqual(second, both[1:]) {
		t.Errorf("the second alone: %d chains, %s", len(second), second[0].Session.Options)
	}
	for forms, ok := range map[string]bool{"scrambled whole uneven": true, "scrambled uneven whole": true, "scrambled uneven": true, "scrambled uneven uneven": false,
		"scrambled stun": false, "scrambled pieces": false, "quic uneven": false, "tls uneven": false} {
		way := in
		if kind := strings.Fields(forms)[0]; kind != in.Type {
			way = Inbound{Type: kind, Address: "203.0.113.7", Name: "a.example.com"}
		}
		way.Forms = strings.Fields(forms)[1:]
		if err := (&File{Address: "203.0.113.7", Inbounds: []Inbound{way}, Users: []User{alice}}).Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", forms, err)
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
