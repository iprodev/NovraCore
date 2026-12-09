// SPDX-License-Identifier: AGPL-3.0-or-later

package sockmark

import (
	"context"
	"net"
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// With a mark set, sockets carry it; after it is taken away, new ones do
// not. Marking needs the right to administer the network.
func TestMarked(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	ctx := context.Background()
	read := func(c interface{ File() (*os.File, error) }) int {
		t.Helper()
		f, err := c.File()
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		m, err := unix.GetsockoptInt(int(f.Fd()), unix.SOL_SOCKET, unix.SO_MARK)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	Set(0x6e76)
	defer Set(0)
	socket, err := ListenUDP(ctx, "udp4")
	if err != nil {
		t.Skipf("marking a socket: %v", err)
	}
	defer socket.Close()
	if m := read(socket); m != 0x6e76 {
		t.Errorf("a socket that listens carries %#x", m)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := Dialer().DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if m := read(conn.(*net.TCPConn)); m != 0x6e76 {
		t.Errorf("a stream carries %#x", m)
	}
	Set(0)
	plain, err := ListenUDP(ctx, "udp4")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if m := read(plain); m != 0 {
		t.Errorf("a socket opened after the mark was taken away carries %#x", m)
	}
}
