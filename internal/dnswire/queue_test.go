// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"net"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// byFirstByte classifies a test packet by its first byte: 'a' for one of
// acknowledgements alone, a digit for a segment of that number, anything
// else for neither.
func byFirstByte(p []byte) transport.PacketClass {
	switch {
	case p[0] == 'a':
		return transport.PacketClass{AckOnly: true}
	case p[0] >= '0' && p[0] <= '9':
		return transport.PacketClass{Keyed: true, Key: uint64(p[0])}
	}
	return transport.PacketClass{}
}

func drain(q *packetQueue) []string {
	var out []string
	for it, ok := q.take(); ok; it, ok = q.take() {
		out = append(out, string(q.went(it)))
	}
	return out
}

func same(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

// Without being told what its packets are, the queue lets them go in the
// order they came, and when full drops the oldest.
func TestTheQueueDropsTheOldest(t *testing.T) {
	q := newPacketQueue(3, nil)
	for _, p := range []string{"w", "x", "y", "z"} {
		q.push([]byte(p))
	}
	same(t, drain(q), "x", "y", "z")
	if _, _, dropped := q.counts(); dropped != 1 {
		t.Errorf("%d dropped, want 1", dropped)
	}
}

// A segment sent again while its copy waits takes the copy's place, with
// the newer bytes; acknowledgements go first; a full queue drops the
// oldest of all.
func TestTheQueueKnowsItsPackets(t *testing.T) {
	q := newPacketQueue(8, nil)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"1 old", "2 old", "x", "a1", "1 new", "3", "a2", "2 new"} {
		q.push([]byte(p))
	}
	same(t, drain(q), "a1", "a2", "1 new", "2 new", "x", "3")
	if put, replaced, _ := q.counts(); put != 8 || replaced != 2 {
		t.Errorf("%d put, %d took a copy's place; want 8 and 2", put, replaced)
	}

	q = newPacketQueue(3, nil)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"x", "a1", "y", "a2"} {
		q.push([]byte(p))
	}
	same(t, drain(q), "a1", "a2", "y")

	// Once a copy went, the segment sent again waits as any packet.
	q.push([]byte("4 first"))
	same(t, drain(q), "4 first")
	q.push([]byte("x"))
	q.push([]byte("4 again"))
	same(t, drain(q), "x", "4 again")
}

// takeIf leaves the next packet first when it does not fit.
func TestTheQueueKeepsWhatDoesNotFit(t *testing.T) {
	q := newPacketQueue(4, nil)
	q.push([]byte("long packet"))
	q.push([]byte("s"))
	if it, ok := q.takeIf(func(p []byte) bool { return len(p) < 4 }); ok {
		t.Fatalf("took %q, which does not fit", it.p)
	}
	same(t, drain(q), "long packet", "s")
}

// The queue knows which segments wait, and tells, as each packet goes, how
// long it waited, before it goes: what is told may change it.
func TestTheQueueTellsWhatGoes(t *testing.T) {
	q := newPacketQueue(8, nil)
	q.classifyWith(byFirstByte)
	var told []string
	q.onLeave(func(_ net.Addr, p []byte, waited time.Duration) {
		told = append(told, string(p))
		if waited < 50*time.Millisecond {
			t.Errorf("%q waited %v, want at least 50ms", p, waited)
		}
		p[len(p)-1] = '!'
	})
	q.push([]byte("1 old"))
	q.push([]byte("2 x"))
	if !q.holds('1') || !q.holds('2') || q.holds('3') {
		t.Fatal("the queue does not know which segments wait")
	}
	q.push([]byte("1 new"))
	if !q.holds('1') {
		t.Fatal("a segment sent again while it waits is not known to wait")
	}
	time.Sleep(60 * time.Millisecond)
	same(t, drain(q), "1 ne!", "2 !")
	same(t, told, "1 new", "2 x")
	if q.holds('1') || q.holds('2') {
		t.Error("segments that went are still known to wait")
	}

	// One taken but kept for a roomier answer still waits, until it goes or
	// is dropped.
	q.onLeave(nil)
	q.push([]byte("4"))
	q.push([]byte("5"))
	kept, _ := q.take()
	if !q.holds('4') {
		t.Error("a packet kept for a roomier answer is not known to wait")
	}
	q.went(kept)
	other, _ := q.take()
	q.drop(other)
	if q.holds('4') || q.holds('5') {
		t.Error("a packet that went, or was dropped, is still known to wait")
	}

	// One dropped, the oldest, waits no more either.
	q = newPacketQueue(2, nil)
	q.classifyWith(byFirstByte)
	q.push([]byte("1"))
	q.push([]byte("2"))
	q.push([]byte("3"))
	if q.holds('1') || !q.holds('2') || !q.holds('3') {
		t.Error("a segment dropped is still known to wait, or a waiting one not")
	}
}
