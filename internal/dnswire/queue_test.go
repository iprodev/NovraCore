// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// What a link is given goes in the order it came, past what there is no room for; the oldest
// is dropped where there is more than it holds.
func TestTheQueue(t *testing.T) {
	woken, came := 0, []string{}
	q := newPacketQueue(3, func(p []byte) { came = append(came, string(p)) })
	q.WakeWith(func() { woken++ })
	if q.Waits() || q.Next(100, true) != nil {
		t.Error("something goes of nothing")
	}
	for _, p := range []string{"dropped", "a long one", "x", "y"} {
		q.push([]byte(p))
	}
	var got []string
	for _, room := range []int{5, 5, 5, 100} {
		got = append(got, string(q.Next(room, false)))
	}
	if want := []string{"x", "y", "", "a long one"}; !slices.Equal(got, want) || q.Waits() {
		t.Errorf("went %q, want %q", got, want)
	}
	if woken != 4 {
		t.Errorf("told of %d packets, not 4", woken)
	}
	if !q.Input([]byte("in")) || len(came) != 1 {
		t.Errorf("came %q", came)
	}
}

// source is a session's end of the test's: it has what say gives it, made as it is asked for.
type source struct {
	mu   sync.Mutex
	say  func(room int, anyway bool) []byte
	due  bool // there is something to go
	last time.Time
	wake func()
	came []string
	// foreign is a packet that is for another than this one.
	foreign string
}

func (s *source) Next(room int, anyway bool) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.due && !anyway || time.Since(s.last) < 20*time.Millisecond {
		return nil // one packet at a time
	}
	p := s.say(room, anyway)
	s.due, s.last = false, time.Now()
	return p
}

func (s *source) Waits() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.due
}

func (s *source) Input(p []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if string(p) == s.foreign {
		return false
	}
	s.came = append(s.came, string(p))
	return true
}

func (s *source) WakeWith(wake func()) {
	s.mu.Lock()
	s.wake = wake
	s.mu.Unlock()
}

func (s *source) tell() {
	s.mu.Lock()
	s.due = true
	wake := s.wake
	s.mu.Unlock()
	wake()
}

// The server has an answer's packets from the client's session at the moment the answer goes:
// once the session says there is one, or once the query is not held any longer, when what need
// not go yet does; and the session has what the client sends, but for what is not its own.
func TestAnAnswerIsMadeAsItGoes(t *testing.T) {
	srv, addr, got := startTwinServer(t, 400*time.Millisecond, 0)
	id := clientID()
	s := &source{foreign: "another's"}
	s.say = func(room int, anyway bool) []byte { return fmt.Appendf(nil, "anyway %v", anyway) }
	to := srv.Sessions().(transport.DrawerFor)
	to.DrawFor(ClientAddr(id), s) // before the client is known

	link := dialLink(t, addr)
	defer link.Close()
	begun := time.Now()
	link.WriteTo(queryOf(t, id, false, []byte("its own"), []byte("another's")), nil)
	select {
	case p := <-got:
		if string(p) != "another's" {
			t.Errorf("%q was not taken by the session", p)
		}
	case <-time.After(time.Second):
		t.Error("what was not the session's went nowhere")
	}
	time.Sleep(100 * time.Millisecond)
	s.tell()
	ps, at := answerOn(t, link, time.Second)
	if len(ps) != 1 || string(ps[0]) != "anyway false" || at.Sub(begun) > 300*time.Millisecond {
		t.Errorf("after %v came %q", at.Sub(begun), ps)
	}
	begun = time.Now()
	link.WriteTo(queryOf(t, id, false), nil)
	ps, at = answerOn(t, link, time.Second)
	if d := at.Sub(begun); len(ps) != 1 || string(ps[0]) != "anyway true" || d < 350*time.Millisecond {
		t.Errorf("after %v, with nothing that had to go, came %q", d, ps)
	}
	if !slices.Equal(s.came, []string{"its own"}) {
		t.Errorf("the session had %q", s.came)
	}
	// Once it is over, packets are given for the client again.
	to.DrawFor(ClientAddr(id), nil)
	link.WriteTo(queryOf(t, id, false), nil)
	srv.Sessions().WriteTo([]byte("given"), ClientAddr(id))
	if ps, _ = answerOn(t, link, time.Second); len(ps) != 1 || string(ps[0]) != "given" {
		t.Errorf("without a session came %q", ps)
	}
}

// A client's query waits for what comes for that client, and not until another's comes; the next
// of its own ends the wait, but that a session has time to write.
func TestAQueryIsHeldForItsOwnClient(t *testing.T) {
	srv, addr, _ := startTwinServer(t, 500*time.Millisecond, 0)
	a, b := clientID(), clientID()
	la, lb := dialLink(t, addr), dialLink(t, addr)
	defer la.Close()
	defer lb.Close()
	begun := time.Now()
	la.WriteTo(queryOf(t, a, false), nil)
	for range 5 {
		time.Sleep(20 * time.Millisecond)
		lb.WriteTo(queryOf(t, b, false), nil)
	}
	if ps, at := answerOn(t, la, 2*time.Second); len(ps) != 0 || at.Sub(begun) < 450*time.Millisecond {
		t.Errorf("answered with %q after %v, while another client asked", ps, at.Sub(begun))
	}
	for range 5 {
		answerOn(t, lb, 2*time.Second)
	}

	begun = time.Now()
	la.WriteTo(queryOf(t, a, false), nil)
	time.Sleep(100 * time.Millisecond)
	la.WriteTo(queryOf(t, a, false), nil)
	if _, at := answerOn(t, la, 2*time.Second); at.Sub(begun) > 300*time.Millisecond {
		t.Errorf("answered after %v, the next having come after 100 ms", at.Sub(begun))
	}
	if _, at := answerOn(t, la, 2*time.Second); at.Sub(begun) < 500*time.Millisecond {
		t.Errorf("the last was answered with nothing after %v", at.Sub(begun))
	}

	// Two at once, and what is written a moment after they came goes with the first.
	la.WriteTo(queryOf(t, a, false), nil)
	la.WriteTo(queryOf(t, a, false), nil)
	time.Sleep(holdLeast / 2)
	srv.Sessions().WriteTo([]byte("one"), ClientAddr(a))
	srv.Sessions().WriteTo([]byte("two"), ClientAddr(a))
	got := 0
	for range 2 {
		ps, _ := answerOn(t, la, 2*time.Second)
		got += len(ps)
	}
	if got != 2 {
		t.Errorf("%d of 2 packets came with the two queries that were there", got)
	}

	// No more than so many wait, of a client that asks and asks.
	for range holdMost + 10 {
		la.WriteTo(queryOf(t, a, false), nil)
	}
	time.Sleep(holdLeast * 3)
	q := srv.sessions.queue(a)
	q.mu.Lock()
	held := len(q.held)
	q.mu.Unlock()
	if held > 1 {
		t.Errorf("%d queries of one client are held", held)
	}
}

// lateLink is a link that lets a message go only when the test says so, and has it made then.
type lateLink struct {
	*scriptLink
	room chan struct{}
}

func (l *lateLink) WriteLate(make func() ([]byte, error)) (bool, error) {
	select {
	case <-l.room:
	case <-l.closed:
		return false, net.ErrClosed
	}
	p, err := make()
	if p == nil || err != nil {
		return false, err
	}
	_, err = l.WriteTo(p, nil)
	return err == nil, err
}

// A query is made once the link has room for it, of what there is to say then; and where there
// is nothing by then, none goes.
func TestAQueryIsMadeAsItGoes(t *testing.T) {
	link := &lateLink{newScriptLink(), make(chan struct{})}
	z := mustZone(t, "t.example.com")
	c, err := NewClientConn(link, ClientConfig{Zone: z, Profile: Native})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	asks := func() (packets []string, went bool) {
		t.Helper()
		link.room <- struct{}{}
		select {
		case q := <-link.queries:
			p, err := parseQuery(q)
			if err != nil {
				t.Fatal(err)
			}
			prefix, _ := splitName(p.question.Name.String(), z)
			payload, err := decodePrefix(prefix)
			if err != nil {
				t.Fatal(err)
			}
			_, _, ps, err := Native.ParseUpstream(payload)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range ps {
				packets = append(packets, string(p))
			}
			return packets, true
		case <-time.After(100 * time.Millisecond):
			return nil, false
		}
	}
	what, said := "the first", 0
	var mu sync.Mutex
	s := &source{}
	s.say = func(room int, anyway bool) []byte {
		mu.Lock()
		defer mu.Unlock()
		if said++; what == "" {
			return nil
		}
		p := []byte(what)
		what = ""
		return p
	}
	c.DrawFrom(s)
	s.tell()
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if said > 0 {
		t.Error("made before there was room for it")
	}
	what = "the later"
	mu.Unlock()
	if ps, _ := asks(); !slices.Equal(ps, []string{"the later"}) {
		t.Errorf("went %q", ps)
	}
	s.tell() // and there is nothing after all
	if ps, went := asks(); went {
		t.Errorf("a query went, with %q", ps)
	}
	if _, err := c.WriteTo([]byte("given"), nil); err != nil {
		t.Error(err)
	}
	if link.Close(); !errors.Is(func() error { _, err := link.WriteLate(nil); return err }(), net.ErrClosed) {
		t.Error("the link is not closed")
	}
}
