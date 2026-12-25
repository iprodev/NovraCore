// SPDX-License-Identifier: AGPL-3.0-or-later

package dnswire

import (
	"bytes"
	"testing"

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
		return transport.PacketClass{Keyed: true, Segments: true, Key: uint64(p[0])}
	}
	return transport.PacketClass{}
}

func drain(q *packetQueue) []string {
	var out []string
	for p := q.take(); p != nil; p = q.take() {
		out = append(out, string(p))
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
	q := newPacketQueue(3)
	for _, p := range []string{"w", "x", "y", "z"} {
		q.push([]byte(p))
	}
	same(t, drain(q), "x", "y", "z")
	if _, _, dropped := q.counts(); dropped != 1 {
		t.Errorf("%d dropped, want 1", dropped)
	}
}

// A segment sent again while its copy waits takes the copy's place, with
// the newer bytes; acknowledgements go in turn with the rest; a full queue
// drops its oldest, of each its own.
func TestTheQueueKnowsItsPackets(t *testing.T) {
	q := newPacketQueue(8)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"1 old", "2 old", "x", "a1", "1 new", "3", "a2", "2 new"} {
		q.push([]byte(p))
	}
	same(t, drain(q), "a1", "1 new", "a2", "2 new", "x", "3")
	if put, replaced, _ := q.counts(); put != 8 || replaced != 2 {
		t.Errorf("%d put, %d took a copy's place; want 8 and 2", put, replaced)
	}

	q = newPacketQueue(3)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"x", "a1", "y", "a2", "z", "v"} {
		q.push([]byte(p))
	}
	same(t, drain(q), "a2", "y", "z", "v")

	// Once a copy went, the segment sent again waits as any packet.
	q.push([]byte("4 first"))
	same(t, drain(q), "4 first")
	q.push([]byte("x"))
	q.push([]byte("4 again"))
	same(t, drain(q), "x", "4 again")
}

// Where two copies of a segment may wait, the third takes the second's
// place.
func TestTheQueueHoldsTwoCopies(t *testing.T) {
	q := newPacketQueue(8)
	q.allow(2)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"1 first", "2 first", "1 second", "3", "1 third"} {
		q.push([]byte(p))
	}
	q.allow(1)
	q.push([]byte("1 fourth"))
	same(t, drain(q), "1 first", "2 first", "1 fourth", "3")
}

// takeFit takes the oldest packet that fits, acknowledgements first, past
// those that do not, which stay in their order.
func TestTheQueueLetsWhatFitsPast(t *testing.T) {
	q := newPacketQueue(8)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"1 long packet", "s", "a long acks", "2 long packet", "r", "a1"} {
		q.push([]byte(p))
	}
	var got []string
	for p := q.takeFit(func(p []byte) bool { return len(p) < 4 }, false); p != nil; p = q.takeFit(func(p []byte) bool { return len(p) < 4 }, false) {
		got = append(got, string(p))
	}
	same(t, got, "a1", "s", "r")
	same(t, drain(q), "a long acks", "1 long packet", "2 long packet")
}

// Where segments wait by their numbers, one sent again goes before those after it; its copy
// that waits stays, also where two may; a small one does not get past one that does not fit
// what is left of an answer, but past one that fits none; and what arrived is dropped.
func TestTheQueueInOrder(t *testing.T) {
	q := newPacketQueue(8)
	q.classifyWith(byFirstByte)
	q.order(true, false)
	q.allow(2)
	for _, p := range []string{"4 new", "5", "x", "7", "3 again", "2 again", "8", "4 again", "6 late"} {
		q.push([]byte(p))
	}
	if n := q.waiting(); n != 8 {
		t.Errorf("%d wait", n)
	}
	short := func(p []byte) bool { return len(p) < 3 }
	if p := q.takeFit(short, false); p != nil {
		t.Errorf("%q got past the first", p)
	}
	if p := q.takeFit(short, true); string(p) != "5" {
		t.Errorf("past those that fit no answer went %q", p)
	}
	same(t, drain(q), "2 again", "3 again", "4 new", "x", "6 late", "7", "8")
	q.push([]byte("a1"))
	q.push([]byte("9 long one"))
	if p := q.takeFit(short, false); string(p) != "a1" {
		t.Errorf("acknowledgements first, not %q", p)
	}
	drain(q)
	acks := func(p []byte, key uint64) bool { return bytes.IndexByte(p, byte(key)) >= 0 }
	for _, p := range []string{"1", "2", "3", "x"} {
		q.push([]byte(p))
	}
	q.arrived([]byte("2x"), acks)
	same(t, drain(q), "1", "3", "x")
	q.order(false, false)
	q.push([]byte("1"))
	q.arrived([]byte("1"), acks)
	same(t, drain(q), "1")
	// A windowful fills it, and the first of that is not dropped for what comes besides.
	q.order(true, false)
	for i := range 8 {
		q.push([]byte{byte('0' + i)})
	}
	for range 8 {
		q.push([]byte("x"))
	}
	if got := drain(q); len(got) != 16 || got[0] != "0" {
		t.Errorf("%q", got)
	}
}

// Where what is lost goes again, one that went does so once enough packets said of later
// ones that they arrived, ahead of those that wait; not what the session sends again a moment
// after it went, but that a while after.
func TestTheQueueSendsAgainWhatIsLost(t *testing.T) {
	q := newPacketQueue(8)
	q.classifyWith(byFirstByte)
	q.order(true, true)
	acks := func(p []byte, key uint64) bool { return bytes.IndexByte(p, byte(key)) >= 0 }
	for _, p := range []string{"0", "1", "2", "3", "4", "5", "6"} {
		q.push([]byte(p))
	}
	for range 6 {
		q.take() // 0 to 5
	}
	q.arrived([]byte("0"), acks)
	q.push([]byte("1")) // the session's, too soon
	for _, p := range []string{"2", "3", "5"} {
		q.arrived([]byte(p), acks)
		if n := q.len(); n != 1 {
			t.Fatalf("after %s arrived %d wait", p, n)
		}
	}
	q.arrived([]byte("5"), acks) // said twice: that is known
	if n := q.len(); n != 1 {
		t.Fatalf("%d wait", n)
	}
	same(t, []string{string(q.take())}, "6")
	q.arrived([]byte("6"), acks)
	same(t, drain(q), "1")
	if len(q.went) != 2 {
		t.Errorf("%d went and are not known to have arrived", len(q.went)) // 1 again, and 4
	}
	for i := range q.went {
		q.went[i].at = q.went[i].at.Add(-orderWaits)
	}
	q.push([]byte("4"))
	same(t, drain(q), "4")
	if q.order(true, false); len(q.went) > 0 {
		t.Error("what went is still remembered once the client asks the server itself")
	}
}

// While data and acknowledgements both wait, every other query is the
// data's; and however many acknowledgements come, none puts out data.
func TestAcknowledgementsLeaveRoomForData(t *testing.T) {
	q := newPacketQueue(4)
	q.classifyWith(byFirstByte)
	for _, p := range []string{"1", "2", "3", "4"} {
		q.push([]byte(p))
	}
	for i := 0; i < 20; i++ {
		q.push([]byte{'a', byte('a' + i)})
	}
	same(t, drain(q), "as", "1", "at", "2", "3", "4")
	if _, _, dropped := q.counts(); dropped != 18 {
		t.Errorf("%d dropped, want the 18 oldest acknowledgements", dropped)
	}
}
