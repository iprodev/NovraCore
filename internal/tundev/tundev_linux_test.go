// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build linux && !android

package tundev

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iprodev/novracore/internal/ingress"
	"github.com/iprodev/novracore/internal/transport"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// seen is a dialer that echoes, and remembers what it was asked for.
type seen struct {
	mu    sync.Mutex
	asked []string
}

func (s *seen) note(what string) {
	s.mu.Lock()
	s.asked = append(s.asked, what)
	s.mu.Unlock()
}

func (s *seen) has(what string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.asked {
		if a == what {
			return true
		}
	}
	return false
}

func (s *seen) Sniffs() bool { return false }

func (s *seen) Names() bool { return false }

func (s *seen) NameOnly(transport.Address) bool { return false }

func (s *seen) RefusesPacket(transport.Address) bool { return false }

func (s *seen) DialStream(_ context.Context, dst transport.Address, _ ingress.Seen) (net.Conn, error) {
	s.note("tcp " + dst.String())
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		io.Copy(far, far)
	}()
	return near, nil
}

func (s *seen) DialPacket(_ context.Context, dst transport.Address, _ ingress.Seen) (net.PacketConn, error) {
	s.note("udp " + dst.String())
	return nil, errors.New("no datagrams in this test")
}

// answers answers every DNS query with itself, marked.
type answers struct{}

func (answers) Exchange(_ context.Context, query []byte, _ bool) []byte {
	return append([]byte("answer:"), query...)
}

// In a network of its own, with nothing in it but a stand-in for the
// network card: the device comes up, the rules send traffic into it and
// leave the engine's own alone, what applications send arrives, and Close
// puts everything back.
func TestOpen(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	failed := make(chan string, 1)
	go func() {
		// The thread is given a network of its own and never given
		// back: it ends with the goroutine.
		runtime.LockOSThread()
		defer close(failed)
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			failed <- "skip: a network of its own: " + err.Error()
			return
		}
		if msg := inOwnNetwork(t); msg != "" {
			failed <- msg
		}
	}()
	if msg := <-failed; strings.HasPrefix(msg, "skip: ") {
		t.Skip(msg)
	} else if msg != "" {
		t.Fatal(msg)
	}
}

// inOwnNetwork is the test, on a thread in a network of its own. It
// returns what went wrong.
func inOwnNetwork(t *testing.T) string {
	if lo, err := netlink.LinkByName("lo"); err == nil {
		netlink.LinkSetUp(lo)
	}
	// The stand-in for the network card: an address on a local network
	// and a gateway to everywhere.
	// One end of a pair whose other end nobody listens on.
	card := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "card0"}, PeerName: "card0peer"}
	if err := netlink.LinkAdd(card); err != nil {
		return "skip: a stand-in for the network card: " + err.Error()
	}
	if peer, err := netlink.LinkByName("card0peer"); err == nil {
		netlink.LinkSetUp(peer)
	}
	link, _ := netlink.LinkByName("card0")
	_, local, _ := net.ParseCIDR("192.0.2.2/24")
	local.IP = net.ParseIP("192.0.2.2")
	if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: local}); err != nil {
		return "card0: " + err.Error()
	}
	netlink.LinkSetUp(link)
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Gw: net.ParseIP("192.0.2.1")}); err != nil {
		return "the default route: " + err.Error()
	}
	// What an earlier run that was killed would have left: a rule to
	// the engine's table.
	stale := netlink.NewRule()
	stale.Family, stale.Priority, stale.Table = unix.AF_INET, DefaultPriority+4, DefaultTable
	if err := netlink.RuleAdd(stale); err != nil {
		return "a stale rule: " + err.Error()
	}
	before, _ := netlink.RuleList(unix.AF_INET)

	dev, err := Open(Config{Name: "novratest0"})
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			return "skip: " + err.Error()
		}
		return "Open: " + err.Error()
	}
	if dev.Name() != "novratest0" || dev.MTU() != DefaultMTU {
		return "the device is " + dev.Name()
	}
	tunLink, err := netlink.LinkByName("novratest0")
	if err != nil {
		return "the device is not there: " + err.Error()
	}

	// Where the system sends things now: a datagram socket is pointed
	// at a destination and asked which address it would send from, which
	// is the address of the interface the route leaves through.
	through := func(dst string, mark uint32) string {
		ip := net.ParseIP(dst)
		family, to := unix.AF_INET, unix.Sockaddr(nil)
		if v4 := ip.To4(); v4 != nil {
			to = &unix.SockaddrInet4{Addr: [4]byte(v4), Port: 9}
		} else {
			family, to = unix.AF_INET6, &unix.SockaddrInet6{Addr: [16]byte(ip.To16()), Port: 9}
		}
		fd, err := unix.Socket(family, unix.SOCK_DGRAM, 0)
		if err != nil {
			return "no socket: " + err.Error()
		}
		defer unix.Close(fd)
		if mark != 0 {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, int(mark)); err != nil {
				return "no mark: " + err.Error()
			}
		}
		if err := unix.Connect(fd, to); err != nil {
			return "nowhere: " + err.Error()
		}
		from, _ := unix.Getsockname(fd)
		switch a := from.(type) {
		case *unix.SockaddrInet4:
			switch net.IP(a.Addr[:]).String() {
			case "198.18.110.1":
				return "novratest0"
			case "192.0.2.2":
				return "card0"
			case "127.0.0.1":
				return "lo"
			}
			return net.IP(a.Addr[:]).String()
		case *unix.SockaddrInet6:
			if net.IP(a.Addr[:]).String() == "fd6e:6f76:7261::1" {
				return "novratest0"
			}
			return net.IP(a.Addr[:]).String()
		}
		return "?"
	}
	for _, c := range []struct {
		dst  string
		mark uint32
		want string
	}{
		{"198.51.100.7", 0, "novratest0"},      // the internet: into the device
		{"198.51.100.7", DefaultMark, "card0"}, // the engine's own: around it
		{"192.0.2.50", 0, "card0"},             // the local network: as before
		{"2001:db8::7", 0, "novratest0"},
		{"127.0.0.1", 0, "lo"},
	} {
		if _, err := os.Stat("/proc/sys/net/ipv6"); err != nil && strings.Contains(c.dst, ":") {
			continue // a system without IPv6
		}
		if got := through(c.dst, c.mark); got != c.want {
			return "a packet for " + c.dst + " goes through " + got + ", want " + c.want
		}
	}

	// And what arrives.
	world := &seen{}
	in, err := ingress.Start(dev, world, answers{}, nil, nil)
	if err != nil {
		return "the ingress: " + err.Error()
	}
	// Sockets are opened by hand: this thread is the one in the network.
	socket := func(kind int, dst [4]byte, port int, mark int) (int, error) {
		fd, err := unix.Socket(unix.AF_INET, kind, 0)
		if err != nil {
			return -1, err
		}
		tv := unix.Timeval{Sec: 5}
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
		unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &tv)
		if mark != 0 {
			if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, mark); err != nil {
				unix.Close(fd)
				return -1, err
			}
		}
		if err := unix.Connect(fd, &unix.SockaddrInet4{Addr: dst, Port: port}); err != nil {
			unix.Close(fd)
			return -1, err
		}
		return fd, nil
	}
	exchange := func(fd int, text string) string {
		defer unix.Close(fd)
		if _, err := unix.Write(fd, []byte(text)); err != nil {
			return "write: " + err.Error()
		}
		buf := make([]byte, 200)
		got := 0
		for got < len(text) {
			n, err := unix.Read(fd, buf[got:])
			if err != nil || n == 0 {
				return "read: " + errString(err)
			}
			got += n
			if !strings.HasPrefix(text, string(buf[:min(got, len(text))])) {
				break
			}
		}
		return string(buf[:got])
	}

	// A connection to somewhere on the internet.
	fd, err := socket(unix.SOCK_STREAM, [4]byte{198, 51, 100, 7}, 80, 0)
	if err != nil {
		return "connecting through the device: " + err.Error()
	}
	if got := exchange(fd, "ping through the device"); got != "ping through the device" {
		return "the echo through the device: " + got
	}
	if !world.has("tcp 198.51.100.7:80") {
		return "the connection was not seen by the ingress"
	}
	// A DNS query for a resolver on the local network: into the device
	// all the same, and answered there.
	fd, err = socket(unix.SOCK_DGRAM, [4]byte{192, 0, 2, 53}, 53, 0)
	if err != nil {
		return "a DNS socket: " + err.Error()
	}
	if _, err := unix.Write(fd, []byte("query")); err != nil {
		return "a DNS query: " + err.Error()
	}
	buf := make([]byte, 100)
	n, err := unix.Read(fd, buf)
	unix.Close(fd)
	if err != nil || string(buf[:n]) != "answer:query" {
		return "the answer to a DNS query for a local resolver: " + string(buf[:max(n, 0)]) + " " + errString(err)
	}
	// Over TCP too: one rule names the port, and no protocol.
	fd, err = socket(unix.SOCK_STREAM, [4]byte{192, 0, 2, 53}, 53, 0)
	if err != nil {
		return "a DNS connection: " + err.Error()
	}
	if _, err := unix.Write(fd, []byte("\x00\x05query")); err != nil {
		unix.Close(fd)
		return "a DNS query over TCP: " + err.Error()
	}
	want := "\x00\x0canswer:query"
	n = 0
	for n < len(want) {
		got, err := unix.Read(fd, buf[n:])
		if err != nil || got == 0 {
			break
		}
		n += got
	}
	unix.Close(fd)
	if string(buf[:n]) != want {
		return "the answer to a DNS query over TCP for a local resolver: " + strconv.Quote(string(buf[:n]))
	}
	list, _ := netlink.RuleList(unix.AF_INET)
	for _, r := range list {
		if r.Dport != nil && r.IPProto != 0 {
			return "the rule for DNS names a protocol"
		}
	}
	// A datagram of the engine's own does not come into the device; one
	// without the mark does.
	for _, c := range []struct {
		port, mark int
		want       bool
	}{{9001, DefaultMark, false}, {9002, 0, true}} {
		fd, err := socket(unix.SOCK_DGRAM, [4]byte{198, 51, 100, 9}, c.port, c.mark)
		if err != nil {
			return "a datagram socket: " + err.Error()
		}
		unix.Write(fd, []byte("x"))
		unix.Close(fd)
	}
	deadline := time.Now().Add(3 * time.Second)
	for !world.has("udp 198.51.100.9:9002") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !world.has("udp 198.51.100.9:9002") {
		return "a datagram without the mark did not come into the device"
	}
	if world.has("udp 198.51.100.9:9001") {
		return "a datagram with the engine's mark came into the device"
	}

	// Close puts things back: the device is gone, and so are the rules,
	// the stale one included.
	if err := in.Close(); err != nil {
		return "Close: " + err.Error()
	}
	dev.Close()
	gone := time.Now().Add(3 * time.Second)
	for time.Now().Before(gone) {
		if _, err := netlink.LinkByIndex(tunLink.Attrs().Index); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := netlink.LinkByName("novratest0"); err == nil {
		return "the device outlived Close"
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		left, _ := netlink.RuleList(family)
		for _, r := range left {
			if r.Table == DefaultTable || r.Priority >= DefaultPriority && r.Priority < DefaultPriority+rules {
				return "a rule outlived Close: " + r.String()
			}
		}
	}
	if after, _ := netlink.RuleList(unix.AF_INET); len(after) != len(before)-1 {
		return "the rules after Close are not the rules before Open without the stale one"
	}
	if got := through("198.51.100.7", 0); got != "card0" {
		return "after Close a packet for the internet goes through " + got
	}
	return ""
}

func errString(err error) string {
	if err == nil {
		return "nothing"
	}
	return err.Error()
}
