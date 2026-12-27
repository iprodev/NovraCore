// SPDX-License-Identifier: AGPL-3.0-or-later

package router

import (
	"errors"
	"os"
	"time"

	"github.com/iprodev/novracore/internal/quicinitial"
)

const (
	// MostFirst is how many of a flow's datagrams are read for a name at most. A
	// browser's ClientHello has two, with a post-quantum key share, and a third where
	// it takes a connection up again and the site gave it a large ticket.
	MostFirst = 8
	// mostFirstBytes is the same in bytes: none is read once that many are held. QUIC
	// begins with datagrams that fit any line, of 1500 bytes and less.
	mostFirstBytes = MostFirst * 1500
)

// ReadFirstDatagrams reads what an application sends first in a flow of datagrams:
// the first, which says what it speaks (DatagramProtocol), and, where names asks for
// the name it wants and it begins a QUIC connection, as many more as have it, for wait
// at most after the first. What was read is returned in its order, and has to be sent
// on. What is not QUIC waits for nothing.
//
// read returns the next datagram, for the caller to keep, or os.ErrDeadlineExceeded at
// the time it is given; the first is read with no such time.
func ReadFirstDatagrams(names bool, wait time.Duration, read func(until time.Time) ([]byte, error)) (first [][]byte, name, protocol string, err error) {
	d, err := read(time.Time{})
	if err != nil {
		return nil, "", "", err
	}
	first, protocol = [][]byte{d}, DatagramProtocol(d)
	if !names || protocol != "quic" {
		return first, "", protocol, nil
	}
	var q QUICName
	until := time.Now().Add(wait)
	for held := 0; ; {
		held += len(d)
		var more bool
		if name, more = q.Add(d); !more || len(first) == MostFirst || held >= mostFirstBytes {
			return first, name, protocol, nil
		}
		if d, err = read(until); errors.Is(err, os.ErrDeadlineExceeded) {
			return first, "", protocol, nil
		} else if err != nil {
			return first, "", protocol, err
		}
		first = append(first, d)
	}
}

// QUICName looks in the datagrams a QUIC client sends first for the name of the server
// it wants: the server name of its ClientHello, as Name does in a stream. Browsers send
// theirs in several pieces, over several datagrams, and mix them on purpose; each says
// where it belongs, and they are put together by that. The zero value is ready.
type QUICName struct {
	open   quicinitial.Opener
	opened bool
	// hello is the ClientHello as far as it is known, and has says of which of its
	// bytes that is so, a bit each.
	hello []byte
	has   [SniffLimit / 64]uint64
}

// Add looks at the next datagram. more reports that no name was found yet and that the
// next could have it; it is false once a name was found, once the ClientHello is whole
// and has none, and where the first datagram cannot be read.
func (q *QUICName) Add(d []byte) (name string, more bool) {
	if q.open.Open(d, q.put) {
		q.opened = true
	}
	if !q.opened {
		return "", false
	}
	hello := q.hello[:q.whole()]
	if len(hello) < 4 {
		return "", true
	}
	if hello[0] != 1 {
		return "", false // a handshake message, but not a ClientHello
	}
	want := 4 + (int(hello[1])<<16 | int(hello[2])<<8 | int(hello[3]))
	if name := helloName(hello[4:min(len(hello), want)]); name != "" {
		return name, false
	}
	return "", len(hello) < want && len(hello) < SniffLimit
}

// put takes a piece of the ClientHello; what is past SniffLimit is left out.
func (q *QUICName) put(offset uint64, piece []byte) {
	if offset >= SniffLimit {
		return
	}
	at := int(offset)
	end := min(at+len(piece), SniffLimit)
	if end > len(q.hello) {
		q.hello = append(q.hello, make([]byte, end-len(q.hello))...)
	}
	copy(q.hello[at:end], piece)
	for ; at < end && at%64 != 0; at++ {
		q.has[at/64] |= 1 << (at % 64)
	}
	for ; at+64 <= end; at += 64 {
		q.has[at/64] = ^uint64(0)
	}
	for ; at < end; at++ {
		q.has[at/64] |= 1 << (at % 64)
	}
}

// whole returns how much of the ClientHello is there from its beginning, with nothing
// missing in between.
func (q *QUICName) whole() int {
	n := 0
	for n < len(q.hello) && q.has[n/64]&(1<<(n%64)) != 0 {
		if n%64 == 0 && q.has[n/64] == ^uint64(0) {
			n += 64
		} else {
			n++
		}
	}
	return min(n, len(q.hello))
}
