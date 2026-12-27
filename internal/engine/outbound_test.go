// SPDX-License-Identifier: AGPL-3.0-or-later

package engine

import (
	"bytes"
	"io"
	"net"
	"testing"

	"github.com/iprodev/novracore/internal/relay"
)

// A stream is counted the same whether it is read or writes itself out, and one
// that can write itself out does: it then holds a buffer only while there is
// something in it.
func TestStreamsAreCountedAsTheyWriteThemselvesOut(t *testing.T) {
	sent := bytes.Repeat([]byte("0123456789"), 10000)
	for name, wrap := range map[string]func(net.Conn) net.Conn{
		"framed": func(c net.Conn) net.Conn { return relay.NewFramedConn(c) },
		"plain":  func(c net.Conn) net.Conn { return c },
	} {
		near, far := net.Pipe()
		go func() {
			from := wrap(far)
			from.Write(sent)
			from.Close()
		}()
		c := new(counters)
		var conn net.Conn = &countedConn{Conn: wrap(near), c: c}
		if half, ok := conn.(*countedConn).Conn.(halfCloser); ok {
			conn = &countedHalfConn{countedConn: conn.(*countedConn), half: half}
		}
		if _, ok := conn.(io.WriterTo); !ok {
			t.Errorf("%s: it does not write itself out", name)
		}
		var got bytes.Buffer
		// Not to the buffer itself, which would do the reading.
		n, err := io.Copy(struct{ io.Writer }{&got}, conn)
		if err != nil || n != int64(len(sent)) || !bytes.Equal(got.Bytes(), sent) {
			t.Errorf("%s: %d bytes came as %d, and %d were told: %v", name, len(sent), got.Len(), n, err)
		}
		if c.received.Load() != uint64(len(sent)) || c.sent.Load() != 0 {
			t.Errorf("%s: %d bytes counted as received and %d as sent", name, c.received.Load(), c.sent.Load())
		}
		near.Close()
	}
}
