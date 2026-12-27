// SPDX-License-Identifier: AGPL-3.0-or-later

package udpfrag

import (
	"errors"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// modes returns how a socket finds the size that fits, for IPv4 and for IPv6 (-1 of a
// socket for IPv4).
func modes(t *testing.T, c *net.UDPConn) (v4, v6 int) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	v6 = -1
	if err := raw.Control(func(fd uintptr) {
		v4, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER)
		if domain, _ := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN); domain == unix.AF_INET6 && err == nil {
			v6, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v4, v6
}

// refuse has the socket refuse what does not fit, as a QUIC library sets it.
func refuse(t *testing.T, c *net.UDPConn) {
	t.Helper()
	raw, err := c.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	_, six := modes(t, c)
	if cerr := raw.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		if six != -1 && err == nil {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		}
	}); cerr != nil || err != nil {
		t.Fatal(cerr, err)
	}
}

// The setting takes hold of the sockets that are open, and of each that is opened
// later, in both families; taken back, each is as it was.
func TestTheSocketsGoByIt(t *testing.T) {
	var s Sockets
	keep := func(c *net.UDPConn) *net.UDPConn {
		if err := s.Keep(c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	_, six := modes(t, open(t, "udp", ":0"))
	want := func(c *net.UDPConn, v4, v6 int) {
		t.Helper()
		if six == -1 {
			v6 = -1 // a system without IPv6: its sockets are for IPv4
		}
		if a, b := modes(t, c); a != v4 || b != v6 {
			t.Fatalf("%v: IPv4 %d, IPv6 %d; want %d and %d", c.LocalAddr(), a, b, v4, v6)
		}
	}
	four, dual := keep(open(t, "udp4", "127.0.0.1:0")), keep(open(t, "udp", ":0"))
	quic := open(t, "udp", ":0")
	refuse(t, quic)
	keep(quic)
	want(four, unix.IP_PMTUDISC_WANT, -1)
	want(dual, unix.IP_PMTUDISC_WANT, unix.IPV6_PMTUDISC_WANT)

	if err := s.Never(true); err != nil {
		t.Fatal(err)
	}
	want(four, unix.IP_PMTUDISC_PROBE, -1)
	want(dual, unix.IP_PMTUDISC_PROBE, unix.IPV6_PMTUDISC_PROBE)
	want(quic, unix.IP_PMTUDISC_PROBE, unix.IPV6_PMTUDISC_PROBE)
	later := keep(open(t, "udp", ":0"))
	want(later, unix.IP_PMTUDISC_PROBE, unix.IPV6_PMTUDISC_PROBE)
	client, err := net.DialUDP("udp", nil, four.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	want(keep(client), unix.IP_PMTUDISC_PROBE, -1)
	// A library that sets its own once it is given the socket.
	refuse(t, later)

	if err := s.Never(false); err != nil {
		t.Fatal(err)
	}
	want(four, unix.IP_PMTUDISC_WANT, -1)
	want(dual, unix.IP_PMTUDISC_WANT, unix.IPV6_PMTUDISC_WANT)
	want(client, unix.IP_PMTUDISC_WANT, -1)
	want(quic, unix.IP_PMTUDISC_DO, unix.IPV6_PMTUDISC_DO)
	want(later, unix.IP_PMTUDISC_DO, unix.IPV6_PMTUDISC_DO)
	want(keep(open(t, "udp4", "127.0.0.1:0")), unix.IP_PMTUDISC_WANT, -1)
}

// A socket that cannot be kept from sending fragments has the change refused, and the
// others are as they were.
func TestAChangeThatFails(t *testing.T) {
	var s Sockets
	c := open(t, "udp4", "127.0.0.1:0")
	if err := s.Keep(c); err != nil {
		t.Fatal(err)
	}
	// One that is no socket of the Internet has no such option.
	other, err := net.ListenPacket("unixgram", t.TempDir()+"/s")
	if err != nil {
		t.Skip(err)
	}
	defer other.Close()
	raw, _ := other.(*net.UnixConn).SyscallConn()
	raw.Control(func(fd uintptr) { _, err = forbid(fd) })
	if !errors.Is(err, unix.EOPNOTSUPP) && !errors.Is(err, unix.ENOPROTOOPT) {
		t.Fatalf("a socket without the option: %v", err)
	}
	if v4, _ := modes(t, c); v4 != unix.IP_PMTUDISC_WANT {
		t.Fatalf("IPv4 %d", v4)
	}
}
