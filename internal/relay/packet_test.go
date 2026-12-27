// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/transport"
)

// A datagram socket over a stream tells that a datagram has come before it is
// given room for it. A deadline that passes while none has come is one, and what
// comes later is whole, wherever in the length of a datagram it passed; one that
// passes in the middle of a datagram is the end.
func TestPacketConnWaits(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	conn := NewPacketConn(near)
	wait := func(d time.Duration) error {
		conn.SetReadDeadline(time.Now().Add(d))
		return transport.WaitDatagram(conn)
	}
	if err := wait(20 * time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("nothing came: %v", err)
	}
	go far.Write([]byte{0})
	if err := wait(100 * time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("half a length came: %v", err)
	}
	go far.Write([]byte{5, 'h', 'e', 'l', 'l', 'o', 0, 0, 0, 2, 'o'})
	for range 2 { // however often it is asked
		if err := wait(5 * time.Second); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 100)
	if n, _, err := conn.ReadFrom(buf); err != nil || string(buf[:n]) != "hello" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}
	if err := wait(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if n, _, err := conn.ReadFrom(buf); err != nil || n != 0 {
		t.Fatalf("an empty datagram: %d bytes, %v", n, err)
	}

	if err := wait(100 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	var timeout net.Error
	if _, _, err := conn.ReadFrom(buf); !errors.Is(err, errCutShort) || errors.As(err, &timeout) {
		t.Errorf("the deadline passed in the middle of a datagram: %v", err)
	}
	far.Close()
	if _, _, err := NewPacketConn(near).ReadFrom(buf); !errors.Is(err, io.EOF) {
		t.Errorf("the stream ended: %v", err)
	}
}
