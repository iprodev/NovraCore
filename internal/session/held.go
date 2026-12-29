// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import "sync"

// held is what one end wrote of a session and the far end has not read yet: up to some
// mebibytes of it, more coming at its end all the time and as much being read from its
// front. It is kept in blocks. In one piece all of it was copied into a larger one again
// and again, which took a server that many download from a twelfth of its time.
type held struct {
	blocks []*heldBlock
	from   int // where it begins, in the first of them
	size   int
}

const heldSize = 16 << 10

type heldBlock [heldSize]byte

var heldBlocks = sync.Pool{New: func() any { return new(heldBlock) }}

// add puts p after what there is.
func (h *held) add(p []byte) {
	for len(p) > 0 {
		end := h.from + h.size
		if end == len(h.blocks)*heldSize {
			h.blocks = append(h.blocks, heldBlocks.Get().(*heldBlock))
		}
		n := copy(h.blocks[end/heldSize][end%heldSize:], p)
		h.size, p = h.size+n, p[n:]
	}
}

// drop takes n bytes from its front.
func (h *held) drop(n int) {
	h.from, h.size = h.from+n, h.size-n
	for len(h.blocks) > 0 && (h.from >= heldSize || h.size == 0) {
		heldBlocks.Put(h.blocks[0])
		h.blocks[0], h.blocks, h.from = nil, h.blocks[1:], max(h.from-heldSize, 0)
	}
	if h.size == 0 {
		h.blocks, h.from = nil, 0
	}
}

// appendTo appends to b the n bytes that come after the first at.
func (h *held) appendTo(b []byte, at, n int) []byte {
	for at += h.from; n > 0; {
		p := h.blocks[at/heldSize][at%heldSize:]
		p = p[:min(n, len(p))]
		b, at, n = append(b, p...), at+len(p), n-len(p)
	}
	return b
}
