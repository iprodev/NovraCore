// SPDX-License-Identifier: AGPL-3.0-or-later

package scramble

import (
	"bytes"
	"errors"
	"io"
	"math/bits"
	"slices"
	"testing"
	"time"
)

// chinaStops is the rule China's firewall was seen to go by (Wu et al.,
// USENIX Security 2023, algorithm 1), for a connection's first packet from
// the client: it is stopped unless one of these holds.
func chinaStops(p []byte) bool {
	set, text, run, longest := 0, 0, 0, 0
	for _, b := range p {
		set += bits.OnesCount8(b)
		if b >= 0x20 && b <= 0x7e {
			text++
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	each := float64(set) / float64(len(p))
	switch {
	case each <= 3.4 || each >= 4.6: // the share of bits set
	case len(p) >= 6 && !slices.ContainsFunc(p[:6], func(b byte) bool { return b < 0x20 || b > 0x7e }): // text first
	case 2*text > len(p): // more than half is text
	case longest > 20: // or 20 bytes of it in a row
	case len(p) >= 3 && (p[0] == 0x16 || p[0] == 0x17) && p[1] == 3 && p[2] <= 9: // TLS
	case bytes.HasPrefix(p, []byte("GET ")) || bytes.HasPrefix(p, []byte("PUT ")) || bytes.HasPrefix(p, []byte("POST ")) || bytes.HasPrefix(p, []byte("HEAD ")):
	default:
		return true
	}
	return false
}

// The rule stops the first form and never the second, whatever is sent and
// however short the network's segments are; and it is by its bits that the
// second is let go, one way as often as the other.
func TestTheSecondFormIsNotStoppedByChinasRule(t *testing.T) {
	const n = 1000
	for _, length := range []int{1, 60, 180, 700, 1300, 5000} {
		stopped, less := 0, 0
		for range n {
			r := &recorder{}
			Client(r, password).Write(make([]byte, length))
			if chinaStops(r.writes[0]) {
				stopped++
			}
			r = &recorder{}
			Uneven(r, password).Write(make([]byte, length))
			p := r.writes[0]
			for _, segment := range []int{len(p), 1360, 1220, 536, 256} {
				if q := p[:min(segment, len(p))]; chinaStops(q) || !uneven(q) {
					t.Fatalf("%d bytes sent: stopped by the first %d bytes of the first packet of %d", length, len(q), len(p))
				}
			}
			set := 0
			for _, b := range p {
				set += bits.OnesCount8(b)
			}
			if set < 4*len(p) {
				less++
			}
		}
		if stopped < n*99/100 {
			t.Errorf("%d bytes sent: the rule stops only %d of %d in the first form", length, stopped, n)
		}
		if less < n*2/5 || less > n*3/5 {
			t.Errorf("%d bytes sent: %d of %d have few bits set, the others many", length, less, n)
		}
	}
}

// No byte of the second form's first packet is one more often than chance
// has it for what is so uneven: there is no header.
func TestNothingInTheSecondFormIsFixed(t *testing.T) {
	const n, look = 10_000, 100
	var at [look][256]int
	seen := 0
	for range n {
		r := &recorder{}
		Uneven(r, password).Write(make([]byte, 1300))
		p := r.writes[0]
		if len(p) < look {
			continue
		}
		seen++
		for i := range at {
			at[i][p[i]]++
		}
	}
	if seen < n*9/10 {
		t.Errorf("only %d of %d packets have %d bytes", seen, n, look)
	}
	for i := range at {
		// All of a byte's bits unset, or all set, is the likeliest there is.
		if most := slices.Max(at[i][:]); most > seen*14/100 {
			t.Errorf("byte %d is one and the same in %d of %d packets", i, most, seen)
		}
	}
}

// All but the first packet is the first form's: with what was strewn taken
// out, what a client in the second form sends is what one in the first does.
func TestOnlyTheFirstPacketIsUneven(t *testing.T) {
	set, all := 0, 0
	for range 300 {
		r := &recorder{}
		c := Uneven(r, password)
		for range sized + 1 {
			c.Write(make([]byte, 700))
		}
		at, size := places(password, r.writes[0][:seedSize])
		if size != len(r.writes[0]) {
			t.Fatalf("the first packet has %d bytes, not the %d its seed says", len(r.writes[0]), size)
		}
		var stream []byte
		for _, i := range at {
			stream = append(stream, r.writes[0][i])
		}
		for _, p := range r.writes[1:] {
			stream = append(stream, p...)
			for _, b := range p {
				set += bits.OnesCount8(b)
				all += 8
			}
		}
		if !c.opens(stream[:nonceSize+clockSize+proofSize]) {
			t.Fatal("what is left is not the first form's")
		}
		if last := r.writes[len(r.writes)-1]; len(last) != 700 {
			t.Fatalf("700 bytes went as %d, later on", len(last))
		}
	}
	if share := float64(set) / float64(all); share < 0.499 || share > 0.501 {
		t.Errorf("%.4f of the bits are set after the first packet", share)
	}
}

// The second form's first packet is looked at as the first's: by the proof,
// the nonce and the clock in it. What is strewn may be anything: changed, the
// packet is the same one, sent before.
func TestTheSecondFormsFirstPacketIsLookedAt(t *testing.T) {
	r := &recorder{}
	Uneven(r, password).Write(make([]byte, 50))
	first := r.writes[0]
	sent := bytes.Join(r.writes, nil)
	at, _ := places(password, first[:seedSize])
	nonce := make([]byte, nonceSize)
	for i := range nonce {
		nonce[i] = first[at[i]]
	}
	read := func(p []byte, password string, fresh func([]byte, time.Time) bool) (int, error) {
		g := &given{}
		g.Reader.Reset(p)
		return io.ReadFull(Server(g, password, fresh), make([]byte, 50))
	}
	asked := 0
	take := func(n []byte, clock time.Time) bool {
		asked++
		if off := time.Since(clock); !bytes.Equal(n, nonce) || off < -time.Second || off > 5*time.Second {
			t.Errorf("asked of %x, %v ago", n, off)
		}
		return true
	}
	if n, err := read(sent, password, take); n != 50 || err != nil || asked != 1 {
		t.Fatalf("%d bytes, %v, asked %d times", n, err, asked)
	}
	if n, err := read(sent, password, func([]byte, time.Time) bool { return false }); n != 0 || !errors.Is(err, ErrNotOurs) {
		t.Errorf("not to be taken: %d bytes, %v", n, err)
	}
	never := func([]byte, time.Time) bool { t.Error("asked"); return true }
	if n, err := read(sent, "another password", never); n != 0 || !errors.Is(err, ErrNotOurs) {
		t.Errorf("another password: %d bytes, %v", n, err)
	}
	if n, err := read(first[:len(first)-1], password, never); n != 0 || !errors.Is(err, ErrNotOurs) {
		t.Errorf("not all of it: %d bytes, %v", n, err)
	}
	for i := range first {
		changed := bytes.Clone(sent)
		changed[i] ^= 1
		place, own := slices.BinarySearch(at, i)
		switch {
		case i < seedSize, own && place < nonceSize+clockSize+proofSize:
			if n, err := read(changed, password, never); n != 0 || !errors.Is(err, ErrNotOurs) {
				t.Errorf("byte %d changed: %d bytes, %v", i, n, err)
			}
		case !own:
			asked = 0
			if n, err := read(changed, password, take); n != 50 || err != nil || asked != 1 {
				t.Errorf("byte %d, thrown away, changed: %d bytes, %v, asked %d times", i, n, err, asked)
			}
		}
	}
}
