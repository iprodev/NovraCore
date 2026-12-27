// SPDX-License-Identifier: AGPL-3.0-or-later

package transport

import (
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

// A socket of the system's tells that a datagram has come, and leaves it there
// for the read that follows; one that cannot tell has the read wait.
func TestWaitDatagram(t *testing.T) {
	far, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer far.Close()
	near, err := net.Dial("udp", far.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	conn := ConnectedPacketConn(near)
	buf := make([]byte, 100)
	if canWaitReadable {
		conn.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
		if err := WaitDatagram(conn); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("nothing came: %v", err)
		}
		conn.SetReadDeadline(time.Time{})
		for _, sent := range []string{"hello", ""} {
			go func() {
				time.Sleep(20 * time.Millisecond)
				far.WriteTo([]byte(sent), near.LocalAddr())
			}()
			start := time.Now()
			if err := WaitDatagram(conn); err != nil || time.Since(start) < 10*time.Millisecond {
				t.Errorf("%q: %v after %v", sent, err, time.Since(start))
			}
			if n, _, err := conn.ReadFrom(buf); err != nil || string(buf[:n]) != sent {
				t.Errorf("%q was read as %q: %v", sent, buf[:n], err)
			}
		}
		near.Close()
		if err := WaitDatagram(conn); err == nil {
			t.Error("a datagram came to a closed socket")
		}
	}

	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if err := WaitDatagram(ConnectedPacketConn(a)); err != nil {
		t.Errorf("a socket that cannot tell: %v", err)
	}
}
