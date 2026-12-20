// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

// pacedLink is a link that sends at most one query each every, as a
// resolver's budget lets queries go, and notes when each went.
type pacedLink struct {
	udpLink
	every time.Duration

	mu   sync.Mutex
	next time.Time
	sent []time.Time
}

func (l *pacedLink) WriteTo(p []byte, addr net.Addr) (int, error) {
	l.mu.Lock()
	now := time.Now()
	wait := l.next.Sub(now)
	if wait < 0 {
		wait = 0
	}
	l.next = now.Add(wait + l.every)
	l.mu.Unlock()
	time.Sleep(wait)
	l.mu.Lock()
	l.sent = append(l.sent, time.Now())
	l.mu.Unlock()
	return l.udpLink.WriteTo(p, addr)
}

// sentBetween counts the queries that went from from to to.
func (l *pacedLink) sentBetween(from, to time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, at := range l.sent {
		if !at.Before(from) && at.Before(to) {
			n++
		}
	}
	return n
}

func (l *pacedLink) times() []time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]time.Time(nil), l.sent...)
}

// TestPollsAtLeastEverySecond: an idle client polls at least once a
// second, so that what the server holds comes within one.
func TestPollsAtLeastEverySecond(t *testing.T) {
	_, addr := startServer(t, Native)
	link := &pacedLink{udpLink: dialLink(t, addr)}
	client, err := NewClientConn(link, ClientConfig{Zone: mustZone(t, "t.example.com"), Profile: Native, Record: RecordTXT})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	start := time.Now()
	time.Sleep(5 * time.Second)
	sent := link.times()
	if len(sent) < 4 {
		t.Fatalf("%d polls in 5 s idle", len(sent))
	}
	last := start
	for i, at := range sent {
		if gap := at.Sub(last); gap > 1200*time.Millisecond {
			t.Errorf("poll %d came %v after the one before", i+1, gap.Round(time.Millisecond))
		}
		last = at
	}
	if gap := time.Since(last); gap > 1200*time.Millisecond {
		t.Errorf("no poll for %v at the end", gap.Round(time.Millisecond))
	}
}

// TestOwedPollsAreDroppedOnAnEmptyAnswer: during a download each answer
// that carried data owes a poll; where queries are paced, as by the
// resolvers' budgets, they pile up. Once the server answers empty, they
// are dropped, not sent one by one for seconds.
func TestOwedPollsAreDroppedOnAnEmptyAnswer(t *testing.T) {
	srv, addr := startServer(t, Native)
	link := &pacedLink{udpLink: dialLink(t, addr), every: 50 * time.Millisecond} // 20 a second
	client, err := NewClientConn(link, ClientConfig{Zone: mustZone(t, "t.example.com"), Profile: Native, Record: RecordTXT})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sessions := srv.Sessions()

	// One packet up, for the server to know the client.
	client.WriteTo([]byte("hello"), nil)
	buf := make([]byte, 2048)
	sessions.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, from, err := sessions.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}

	// A download: packets of a third of what an answer holds.
	const n = 150
	big := bytes.Repeat([]byte("d"), srv.MaxPacketSizeFor(from)/3)
	go func() {
		for i := 0; i < n; i++ {
			sessions.WriteTo(append([]byte{byte(i)}, big...), from)
		}
	}()
	got := map[byte]bool{}
	client.SetReadDeadline(time.Now().Add(30 * time.Second))
	for len(got) < n {
		if _, _, err := client.ReadFrom(buf); err != nil {
			t.Fatalf("after %d packets: %v", len(got), err)
		}
		got[buf[0]] = true
	}
	end := time.Now()

	// Then nothing: the queries of the next 2 s are a few polls, not the
	// pile of owed ones at 20 a second.
	time.Sleep(2 * time.Second)
	if q := link.sentBetween(end, end.Add(2*time.Second)); q > 8 {
		t.Errorf("%d queries in the 2 s after the download ended, with nothing to fetch", q)
	}
}
