// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/kcp"
)

// What KCP writes is known as it is: a segment of data alone by its
// conversation and number, the same when it is sent again; the
// acknowledgements alone as such.
func TestKCPsPacketsAreKnown(t *testing.T) {
	const conv = 0x01020304
	var fromA, fromB [][]byte
	a := kcp.NewKCP(conv, func(buf []byte, size int) { fromA = append(fromA, bytes.Clone(buf[:size])) })
	b := kcp.NewKCP(conv, func(buf []byte, size int) { fromB = append(fromB, bytes.Clone(buf[:size])) })
	for _, k := range []*kcp.KCP{a, b} {
		k.SetMtu(139)
		k.NoDelay(0, 10, 0, 1)
	}
	a.Send(bytes.Repeat([]byte{7}, 300))
	a.Update()
	if len(fromA) != 3 {
		t.Fatalf("KCP wrote %d packets for 300 bytes at 139, want 3", len(fromA))
	}
	keys := map[uint64]bool{}
	for i, p := range fromA {
		c := kcpClass(p)
		if !c.Keyed || c.AckOnly || c.Key>>32 != conv {
			t.Fatalf("packet %d of data: %+v", i, c)
		}
		keys[c.Key] = true
	}
	if len(keys) != 3 {
		t.Fatalf("three segments, %d keys", len(keys))
	}

	for _, p := range fromA {
		b.Input(p, kcp.IKCP_PACKET_REGULAR, true)
	}
	b.Update()
	if len(fromB) == 0 {
		t.Fatal("the far end acknowledged nothing")
	}
	for i, p := range fromB {
		if c := kcpClass(p); !c.AckOnly || c.Keyed {
			t.Errorf("packet %d of acknowledgements: %+v", i, c)
		}
	}

	// Unacknowledged, the first segment goes again: the same key.
	first := kcpClass(fromA[0]).Key
	fromA = nil
	time.Sleep(500 * time.Millisecond)
	a.Update()
	resent := false
	for _, p := range fromA {
		if c := kcpClass(p); c.Keyed && c.Key == first {
			resent = true
		}
	}
	if !resent {
		t.Errorf("the segment sent again was not known as the same: %d packets", len(fromA))
	}

	if c := kcpClass([]byte("not a packet of KCP's at all")); c.Keyed || c.AckOnly {
		t.Errorf("a packet KCP did not write: %+v", c)
	}
}

// As a packet leaves the queue, each segment of data in it is dated as sent
// then, by the time it waited, and told; acknowledgements keep their dates.
func TestKCPsPacketsAreDatedAsTheyGo(t *testing.T) {
	const conv = 0x01020304
	var fromA, fromB [][]byte
	a := kcp.NewKCP(conv, func(buf []byte, size int) { fromA = append(fromA, bytes.Clone(buf[:size])) })
	b := kcp.NewKCP(conv, func(buf []byte, size int) { fromB = append(fromB, bytes.Clone(buf[:size])) })
	for _, k := range []*kcp.KCP{a, b} {
		k.SetMtu(400)
		k.NoDelay(0, 10, 0, 1)
	}
	a.Send(bytes.Repeat([]byte{7}, 100))
	a.Update()
	b.Input(fromA[0], kcp.IKCP_PACKET_REGULAR, false)
	// The far end's acknowledgement and two segments of its own, together.
	b.Send(bytes.Repeat([]byte{8}, 20))
	b.Send(bytes.Repeat([]byte{9}, 20))
	b.Update()
	if len(fromB) != 1 {
		t.Fatalf("the far end wrote %d packets, want one", len(fromB))
	}
	p := fromB[0]
	ts := func(p []byte) (dates []uint32) {
		for ; len(p) >= kcpOverhead; p = p[kcpOverhead+int(binary.LittleEndian.Uint32(p[20:24])):] {
			dates = append(dates, binary.LittleEndian.Uint32(p[8:12]))
		}
		return dates
	}
	before := ts(p)
	if len(before) != 3 || p[4] != kcpAck || p[kcpOverhead+4] != kcpPush {
		t.Fatalf("the packet is not an acknowledgement and two segments of data: %x", p)
	}
	var told [][3]uint32
	kcpLeft(p, 1234*time.Millisecond+400*time.Microsecond, func(conv, sn, ts uint32) { told = append(told, [3]uint32{conv, sn, ts}) })
	after := ts(p)
	if after[0] != before[0] || after[1] != before[1]+1234 || after[2] != before[2]+1234 {
		t.Errorf("dated %v, was %v: want the acknowledgement as it was and the data 1234 ms later", after, before)
	}
	if len(told) != 2 || told[0] != [3]uint32{conv, 0, after[1]} || told[1] != [3]uint32{conv, 1, after[2]} {
		t.Errorf("told %v", told)
	}
}
