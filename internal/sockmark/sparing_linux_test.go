// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/wire"
)

// A connection made to take few packets has what comes on it not acknowledged at once, from
// before it is made; one made as any has, and so has that one once it is to carry on. Both are
// counted as they begin.
func TestSparing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	at := func(c syscall.Conn) (quick int) {
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		raw.Control(func(fd uintptr) { quick, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_QUICKACK) })
		if err != nil {
			t.Fatal(err)
		}
		return quick
	}
	m := &wire.Meter{}
	ctx := wire.With(context.Background(), m)
	for _, sparing := range []bool{false, true} {
		if sparing {
			ctx = Sparing(ctx)
		}
		conn, err := Dialer().DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		Spare(ctx, conn)
		if quick := at(conn.(*net.TCPConn)); (quick == 0) != sparing {
			t.Errorf("sparing %v: what comes is acknowledged at once: %d", sparing, quick)
		}
		wire.TCP(ctx, conn)
		SpareNoMore(m)
		if quick := at(conn.(*net.TCPConn)); quick == 0 {
			t.Errorf("sparing %v, and then no more: what comes is not acknowledged at once", sparing)
		}
		conn.Close()
	}
	if n := m.Begun(); n != 2 {
		t.Errorf("%d connections were counted", n)
	}
	if _, err := Dialer().DialContext(ctx, "udp", ln.Addr().String()); err != nil || m.Begun() != 2 {
		t.Errorf("one over UDP: %v, and %d counted", err, m.Begun())
	}
}
