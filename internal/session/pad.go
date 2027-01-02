// SPDX-License-Identifier: AGPL-3.0-or-later

package session

import (
	"crypto/rand"
	"io"
	mrand "math/rand/v2"
	"net"
	"runtime"
)

// Padding (noise.Pad). A filter that cannot read a way can still see the
// sizes of what goes on it. Two moments tell most: the session's first
// writes, whose sizes are the same on every connection (the hello, the
// welcome), and the TLS handshakes of the connections the session carries,
// whose ClientHello, server's flight and Finished go up and down in sizes
// of their own, one after another, as a proxy's and not as a web page's
// (Xue et al., "Fingerprinting Obfuscated Proxy Traffic with Encapsulated
// TLS Handshakes", USENIX Security 2024). So a way's first writes are
// padded, and so are the next writes after a stream is seen to start or
// answer a TLS handshake: each grows by a pad frame to a size drawn at
// random, which the far end reads and throws away. What is carried is not
// held back for it: a write is padded as it goes. Ways over DNS are not
// padded: there a filter sees the queries, of about one size each, and not
// the sizes of writes.
const (
	// padFirst is how many of a way's first writes are padded.
	padFirst = 4
	// padHandshake is how many writes are padded after a handshake is
	// seen: enough for the ClientHello or the server's flight, the
	// Finished and the first request and answer.
	padHandshake = 6
	// A small write is padded to between padSmall and padSmall+padSpread
	// bytes, a bigger one by up to padSpread bytes more.
	padSmall  = 900
	padSpread = 1300
)

// padOverDNS has ways over DNS padded too: only the bench sets it, to
// measure what padding costs there. Neither end pads a way over DNS, and
// both still take pad frames on one.
var padOverDNS = false

// padNoted, if set, is told how many bytes each pad frame adds: for the
// bench.
var padNoted func(n int)

// padded is batch with a pad frame after it, of a size drawn at random.
func padded(batch []byte) []byte {
	n := len(batch)
	target := n + 64 + mrand.IntN(padSpread)
	if n < padSmall {
		target = padSmall + mrand.IntN(padSpread)
	}
	size := max(target-n-3, 0)
	at := len(batch)
	if padNoted != nil {
		padNoted(3 + size)
	}
	batch = append(batch, framePad, byte(size>>8), byte(size))
	batch = append(batch, make([]byte, size)...)
	rand.Read(batch[at+3:])
	return batch
}

// tlsHello says whether p begins with a TLS ClientHello or ServerHello
// record: as a stream carries it, or in the relay's frame (a length of two
// bytes before it), as a connection through a Novra server goes.
func tlsHello(p []byte) bool {
	if len(p) >= 8 && int(p[0])<<8|int(p[1]) >= 6 && helloRecord(p[2:]) {
		return true
	}
	return helloRecord(p)
}

func helloRecord(p []byte) bool {
	return len(p) >= 6 && p[0] == 0x16 && p[1] == 3 && p[2] <= 4 && (p[5] == 1 || p[5] == 2)
}

// padSoon has the next writes padded, on whichever ways write them.
func (d *durable) padSoon() {
	for {
		left := d.padLeft.Load()
		if left >= padHandshake || d.padLeft.CompareAndSwap(left, padHandshake) {
			return
		}
	}
}

// watch is s, which tells d when a TLS handshake goes through it either
// way, so that d pads what goes next, and writes when d has room (room.go).
func (d *durable) watch(s net.Conn) net.Conn {
	if d == nil {
		return s
	}
	return &watched{Conn: newRoomy(s, d), d: d}
}

// watched is a stream of a session that tells it of the TLS handshakes it
// carries.
type watched struct {
	net.Conn
	d *durable
}

// NetConn is what it watches, which writes when the session has room (transport.Backed).
func (w *watched) NetConn() net.Conn { return w.Conn }

func (w *watched) Write(p []byte) (int, error) {
	if tlsHello(p) {
		w.d.padSoon()
	}
	return w.Conn.Write(p)
}

func (w *watched) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if n > 0 && tlsHello(p[:n]) {
		w.d.padSoon()
	}
	return n, err
}

// WriteTo keeps what the stream below does to write itself out at once,
// looking at what goes.
func (w *watched) WriteTo(dst io.Writer) (int64, error) {
	// smux closes a stream once nothing holds it, and while it writes
	// itself out nothing does but this.
	defer runtime.KeepAlive(w)
	from := w.Conn
	if r, ok := from.(*roomy); ok {
		from = r.Conn
	}
	if wt, ok := from.(io.WriterTo); ok {
		return wt.WriteTo(&lookout{Writer: dst, d: w.d})
	}
	return io.Copy(dst, struct{ io.Reader }{w})
}

// lookout is a writer that tells d of the TLS handshakes written to it.
type lookout struct {
	io.Writer
	d *durable
}

func (l *lookout) Write(p []byte) (int, error) {
	if tlsHello(p) {
		l.d.padSoon()
	}
	return l.Writer.Write(p)
}
