// SPDX-License-Identifier: AGPL-3.0-or-later

package udpsrc

import (
	"net"
	"net/netip"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// As root, in a network of its own: a machine with several addresses of IPv6 and of IPv4,
// one of which is taken away while it is answered from.
func TestAnswersFromEachAddress(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	// Go finds out once, by the loopback addresses, whether a socket takes IPv4 and IPv6.
	listen(t, "udp", ":0")
	runtime.LockOSThread() // and the thread ends with the test
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip(err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	add := func(a string) error {
		at, _ := netlink.ParseAddr(a)
		if at.IP.To4() == nil {
			at.Flags = unix.IFA_F_NODAD
		}
		return netlink.AddrAdd(lo, at)
	}
	hosts := map[string][]string{"udp4": {"192.0.2.1", "192.0.2.2", "198.51.100.3"}}
	if err := add("2001:db8::1/64"); err != nil {
		t.Logf("without IPv6: %v", err)
	} else {
		hosts["udp6"] = []string{"2001:db8::1", "2001:db8::2", "2001:db8:1::3"}
		for _, a := range []string{"2001:db8::2/64", "2001:db8:1::3/64"} {
			if err := add(a); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, a := range []string{"192.0.2.1/24", "192.0.2.2/24", "198.51.100.3/24"} {
		if err := add(a); err != nil {
			t.Fatal(err)
		}
	}
	// ask asks s at host, from the first address of all, and wants the answer from there.
	ask := func(s *net.UDPConn, network, host string) string {
		t.Helper()
		port := s.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		c, err := net.DialUDP(network, &net.UDPAddr{IP: net.ParseIP(hosts[network][0])}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(host), port)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return asks(t, c, host)
	}
	both, plain, remembered := listen(t, "udp", ":0"), listen(t, "udp", ":0"), listen(t, "udp", ":0")
	go echo(New(both))
	go echo(plain)
	go echo(Remembering(New(remembered)))
	for network, all := range hosts {
		one := listen(t, network, ":0")
		go echo(New(one))
		for i, host := range all {
			for name, s := range map[string]*net.UDPConn{"one for " + network: one, "one for both": both, "one that remembers": remembered} {
				if got := ask(s, network, host); got != "to "+host {
					t.Errorf("%s, asked at %s: %q", name, host, got)
				}
			}
			if got := ask(plain, network, host); (got != "") != (i == 0) {
				t.Errorf("as the system has it, asked at %s: %q", host, got)
			}
		}
	}

	// What is sent from an address that is gone leaves from another.
	for network, all := range hosts {
		s := New(listen(t, network, ":0"))
		c := listen(t, network, net.JoinHostPort(all[0], "0"))
		to, gone := c.LocalAddr().(*net.UDPAddr).AddrPort(), netip.MustParseAddr(all[2])
		for i, want := range []string{all[2], all[0]} {
			if n, err := s.WritePacket([]byte("hello"), to, gone); n != 5 || err != nil {
				t.Fatalf("from %v: %d, %v", gone, n, err)
			}
			b := make([]byte, 100)
			_, from, err := c.ReadFrom(b)
			if err != nil || from.(*net.UDPAddr).IP.String() != want {
				t.Errorf("%s, sent %d times: it came from %v, not %s, %v", network, i+1, from, want, err)
			}
			if i == 0 {
				at, _ := netlink.ParseAddr(gone.String() + map[string]string{"udp4": "/24", "udp6": "/64"}[network])
				if err := netlink.AddrDel(lo, at); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

// Packets that are larger than what the line they leave by takes are not cut by the system,
// and go one by one, in fragments, as they always did; those that are not go at once.
func TestManyLargerThanTheLine(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	listen(t, "udp", ":0")
	runtime.LockOSThread() // and the thread ends with the test
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip(err)
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMTU(lo, 1280); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	s := New(listen(t, "udp4", ":0"))
	c := client(t, "127.0.0.1", s.UDPConn)
	to := c.LocalAddr().(*net.UDPAddr).AddrPort()
	for _, size := range []int{1400, 1200, 1400} {
		if err := s.WriteSegments(packetsOf(6, size, 50), size, to, netip.MustParseAddr("127.0.0.1")); err != nil {
			t.Fatal(err)
		}
		comes(t, c, 6, size, 50)
		if !s.TakesSegments() {
			t.Errorf("after some of %d bytes none go at once any more", size)
		}
	}
}
