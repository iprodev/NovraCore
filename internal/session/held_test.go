// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"bytes"
	"math/rand/v2"
	"testing"
)

// What is held is what was put in and not taken out, in its order, whatever the sizes; and
// where all was taken out no block is kept.
func TestHeld(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 9))
	var h held
	var want []byte
	next := byte(0)
	for range 20_000 {
		switch random.IntN(3) {
		case 0:
			p := make([]byte, random.IntN(3*heldSize))
			for i := range p {
				next++
				p[i] = next
			}
			h.add(p)
			want = append(want, p...)
		case 1:
			n := random.IntN(len(want) + 1)
			if random.IntN(8) == 0 {
				n = len(want)
			}
			h.drop(n)
			want = want[n:]
		case 2:
			at := random.IntN(len(want) + 1)
			n := random.IntN(len(want) - at + 1)
			if got := h.appendTo([]byte("a"), at, n); !bytes.Equal(got[1:], want[at:at+n]) || got[0] != 'a' {
				t.Fatalf("%d bytes after %d of %d are not what was put in", n, at, len(want))
			}
		}
		if h.size != len(want) || len(h.blocks) > (h.from+h.size+heldSize-1)/heldSize || h.size == 0 && len(h.blocks) > 0 {
			t.Fatalf("%d bytes are held in %d blocks from %d on, not %d", h.size, len(h.blocks), h.from, len(want))
		}
	}
}
