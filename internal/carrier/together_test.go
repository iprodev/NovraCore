// SPDX-License-Identifier: AGPL-3.0-or-later

package carrier

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// writesConn keeps how long each write on it was.
type writesConn struct {
	net.Conn
	mu    sync.Mutex
	sizes []int
}

func (c *writesConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.sizes = append(c.sizes, len(b))
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *writesConn) written() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int(nil), c.sizes...)
}

// The handshake's last message goes with what is said first, and by itself where nothing is
// for a moment, or where the connection is not to wait.
func TestTheLastOfTheHandshakeGoesWithTheFirstWords(t *testing.T) {
	addr, roots, _, _ := ticketsServer(t)
	for _, tc := range []struct {
		what   string
		most   time.Duration
		pause  time.Duration
		writes int
	}{
		{"with what is said first", 200 * time.Millisecond, 0, 2},
		{"by itself, nothing being said", 20 * time.Millisecond, 200 * time.Millisecond, 3},
		{"by itself, as ever", 0, 0, 3},
	} {
		var on *writesConn
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, _, err := Options{Roots: roots, Together: tc.most}.DialTLS(ctx, "example.com", []string{"http/1.1"}, func(ctx context.Context) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			on = &writesConn{Conn: c}
			return on, err
		})
		cancel()
		if err != nil {
			t.Fatal(tc.what, err)
		}
		time.Sleep(tc.pause)
		if _, err := conn.Write([]byte{1}); err != nil {
			t.Fatal(tc.what, err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
			t.Fatal(tc.what, err)
		}
		if got := on.written(); len(got) != tc.writes {
			t.Errorf("%s: it wrote %v", tc.what, got)
		}
		conn.Write([]byte{1})
		if got := on.written(); len(got) != tc.writes+1 {
			t.Errorf("%s: what came after went as %v", tc.what, got)
		}
		conn.Close()
	}
}
