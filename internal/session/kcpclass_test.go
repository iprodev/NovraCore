// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"testing"
	"time"

	kcp "github.com/xtaci/kcp-go/v5"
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

	// Each of them says of every segment that it arrived, by itself or as one of those before;
	// of none that was not sent, nor of another conversation's.
	for key := range keys {
		n := 0
		for _, p := range fromB {
			if kcpAcks(p, key) {
				n++
			}
		}
		if n == 0 {
			t.Errorf("nothing says that segment %x arrived", key)
		}
		for _, p := range fromB {
			if kcpAcks(p, key+100) || kcpAcks(p, key+1<<32) || kcpAcks(p[:10], key) || kcpAcks(append([]byte{9}, p...), key) {
				t.Errorf("%x says of others that they arrived", p)
			}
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

	// Two small segments in one packet are known by the last, and so are they with an
	// acknowledgement before them.
	two := func(ps ...[]byte) []byte { return bytes.Join(ps, nil) }
	small := func(sn byte) []byte {
		p := make([]byte, kcpOverhead+3)
		p[0], p[4], p[12], p[20] = 9, kcpPush, sn, 3
		return p
	}
	ack := make([]byte, kcpOverhead)
	ack[0], ack[4], ack[12] = 9, kcpAck, 77
	for _, p := range [][]byte{two(small(4), small(5)), two(ack, small(4), small(5))} {
		if c := kcpClass(p); c.Keyed || c.AckOnly || !c.Segments || c.Key != 9<<32|5 {
			t.Errorf("two segments in one packet: %+v", c)
		}
	}
	if c := kcpClass([]byte("not a packet of KCP's at all")); c.Keyed || c.AckOnly || c.Segments {
		t.Errorf("a packet KCP did not write: %+v", c)
	}
}
