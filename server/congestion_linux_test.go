// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux

package server

import (
	"log/slog"
	"net"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func congestionOf(t *testing.T, c net.Conn) string {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var name string
	raw.Control(func(fd uintptr) {
		name, err = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimRight(name, "\x00")
}

func available(t *testing.T, name string) bool {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	raw, _ := ln.(*net.TCPListener).SyscallConn()
	var set error
	raw.Control(func(fd uintptr) { set = setCongestion(fd, name) })
	return set == nil
}

// A way's connections have the congestion control asked for, BBR unless
// told otherwise; where it cannot be had, the system's, and the way
// serves all the same.
func TestWaysAskForBBR(t *testing.T) {
	accepted := func(ln net.Listener) net.Conn {
		t.Helper()
		go func() {
			c, err := net.Dial("tcp", ln.Addr().String())
			if err == nil {
				defer c.Close()
				c.Write([]byte("x"))
			}
		}()
		c, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	log := slog.New(slog.DiscardHandler)
	if available(t, "bbr") {
		ln, cc, err := listenTCP("127.0.0.1:0", log)
		if err != nil {
			t.Fatal(err)
		}
		c := accepted(ln)
		if got := congestionOf(t, c); cc != "bbr" || got != "bbr" {
			t.Errorf("asked for BBR: said %q, the connection has %q", cc, got)
		}
		c.Close()
		ln.Close()
	} else {
		t.Log("BBR is not available here")
	}

	t.Setenv("NOVRA_TCP_CONGESTION", "system")
	ln, cc, err := listenTCP("127.0.0.1:0", log)
	if err != nil {
		t.Fatal(err)
	}
	if cc != "" {
		t.Errorf("the system's asked for, said %q", cc)
	}
	ln.Close()

	t.Setenv("NOVRA_TCP_CONGESTION", "no-such-congestion-control")
	ln, cc, err = listenTCP("127.0.0.1:0", log)
	if err != nil {
		t.Fatalf("a congestion control that cannot be had: %v", err)
	}
	if cc != "" {
		t.Errorf("one that cannot be had, said %q", cc)
	}
	accepted(ln).Close()
	ln.Close()
}
