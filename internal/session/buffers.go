// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"encoding/binary"
	"errors"
	"io"
	"sync"
)

// What is read of a way, and what is written, is borrowed for as long as that takes: a way
// waits for hours, and there are three to a phone. Held all the time, it was 160 KiB for each.

const (
	// waitFrame is what a way waits with for the next frame: room for all but those that
	// carry something of the session's.
	waitFrame = 64
	// usualFrame is the longest frame that is sent.
	usualFrame = 8 + dataChunk
	// batchSize is the longest write: what is ready, up to writeBatch, and then the last
	// frame with all that goes before and after it.
	batchSize = writeBatch + 3 + usualFrame + 3 + 28 + 3 + 8 + 3 + 4
)

var (
	frameBuffers = sync.Pool{New: func() any { return new([usualFrame]byte) }}
	batches      = sync.Pool{New: func() any { b := make([]byte, 0, batchSize); return &b }}
	muxWrites    = sync.Pool{New: func() any { b := make([]byte, 0, 1<<16+8); return &b }}
)

// frames reads a way's frames.
type frames struct {
	r        io.Reader
	small    [waitFrame]byte
	borrowed *[usualFrame]byte
}

// next returns the next frame, whose payload is there until the one after it is asked for.
func (f *frames) next() (typ byte, payload []byte, err error) {
	f.rest()
	if _, err := io.ReadFull(f.r, f.small[:3]); err != nil {
		return 0, nil, err
	}
	typ, payload = f.small[0], f.small[:]
	n := int(binary.BigEndian.Uint16(f.small[1:]))
	switch {
	case n <= waitFrame:
	case n <= usualFrame:
		f.borrowed = frameBuffers.Get().(*[usualFrame]byte)
		payload = f.borrowed[:]
	default:
		payload = make([]byte, n)
	}
	payload = payload[:n]
	if _, err := io.ReadFull(f.r, payload); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return typ, payload, nil
}

// rest gives back what was borrowed.
func (f *frames) rest() {
	if f.borrowed != nil {
		frameBuffers.Put(f.borrowed)
		f.borrowed = nil
	}
}

// pieces is a stream that takes what is one write in pieces. smux looks for it, and otherwise
// keeps 64 KiB for each session, to put a frame's head and its payload into one.
type pieces interface {
	WriteBuffers(v [][]byte) (int, error)
}

// writePieces writes v to w as one write.
func writePieces(w io.Writer, v [][]byte) (int, error) {
	if p, ok := w.(pieces); ok {
		return p.WriteBuffers(v)
	}
	b := muxWrites.Get().(*[]byte)
	defer muxWrites.Put(b)
	*b = (*b)[:0]
	for _, p := range v {
		*b = append(*b, p...)
	}
	return w.Write(*b)
}
