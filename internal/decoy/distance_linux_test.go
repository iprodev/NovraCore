// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy_test

import (
	"context"
	"net"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/iprodev/novracore/internal/decoy"
	"github.com/iprodev/novracore/internal/sockmark"
	"github.com/iprodev/novracore/internal/wire"
)

// A connection that measures how far a server is goes through as many routers as it is told
// to, whatever its dialer does to its sockets first, and in either of the places where one can:
// and that is done all the same. The engine's own dialer is one of them.
func TestWhatMeasuresGoesOnlySoFar(t *testing.T) {
	type key struct{}
	did := 0
	control := func(string, string, syscall.RawConn) error { did++; return nil }
	inContext := func(ctx context.Context, _, _ string, _ syscall.RawConn) error {
		if ctx.Value(key{}) == nil {
			t.Error("the dialer's own is not asked with the context of the connection")
		}
		did++
		return nil
	}
	var m wire.Meter
	ctx := wire.With(context.WithValue(t.Context(), key{}, true), &m)
	for _, tc := range []struct {
		name   string
		dialer *net.Dialer
		does   int
	}{
		{"one that does nothing", &net.Dialer{}, 0},
		{"with a Control", &net.Dialer{Control: control}, 1},
		{"with a ControlContext", &net.Dialer{ControlContext: inContext}, 1},
		{"with both, of which Go takes the second", &net.Dialer{Control: control, ControlContext: inContext}, 1},
		{"the engine's own", sockmark.Dialer(), 0},
	} {
		for _, at := range []struct {
			network, addr string
			level, option int
		}{{"tcp4", "127.0.0.1:0", unix.IPPROTO_IP, unix.IP_TTL}, {"tcp6", "[::1]:0", unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS}} {
			ln, err := net.Listen(at.network, at.addr)
			if err != nil {
				t.Logf("%s: %v", at.network, err)
				continue
			}
			did = 0
			conn, err := decoy.ReachOf(tc.dialer, at.network, ln.Addr().String())(ctx, 7)
			if err != nil {
				t.Fatalf("%s, %s: %v", tc.name, at.network, err)
			}
			raw, err := conn.(*net.TCPConn).SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			through := 0
			raw.Control(func(fd uintptr) { through, err = unix.GetsockoptInt(int(fd), at.level, at.option) })
			if through != 7 || err != nil {
				t.Errorf("%s, %s: it goes through %d routers, %v, and not 7", tc.name, at.network, through, err)
			}
			if did != tc.does {
				t.Errorf("%s, %s: what it does itself was done %d times", tc.name, at.network, did)
			}
			conn.Close()
			ln.Close()
		}
	}
	if m.Begun() == 0 {
		t.Error("those of the engine's own are not counted")
	}
}
