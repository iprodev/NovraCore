// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// road is a network of its own between two namespaces, through routers that
// each packet loses one of its hops at: hops of them on the way to the far
// end. seen is told of what passes the filter, at the router filterAt.
type road struct {
	near, far      *space
	hops, filterAt int
	delay          time.Duration

	mu   sync.Mutex
	seen func(p packet) (pass bool)
	came func(p packet) // what reaches the far end
}

// packet is one of TCP's on the road.
type packet struct {
	up       bool
	ttl      int
	src, dst netip.AddrPort
	seq      uint32
	flags    byte
	payload  []byte
}

// space is a network namespace and the device that is its way out.
type space struct {
	ns, tun *os.File
	no6     bool // the system has no IPv6
}

// in runs fn on a thread of the namespace, which is not used again.
func (s *space) in(t testing.TB, fn func()) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		err := unix.Setns(int(s.ns.Fd()), unix.CLONE_NEWNET)
		if err == nil {
			fn()
		}
		done <- err
	}()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func newSpace(t testing.TB, addrs ...string) *space {
	t.Helper()
	s := &space{}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		done <- s.set(addrs)
	}()
	if err := <-done; err != nil {
		t.Skipf("a network namespace of its own: %v", err)
	}
	t.Cleanup(func() { s.tun.Close(); s.ns.Close() })
	return s
}

func (s *space) set(addrs []string) error {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return err
	}
	var err error
	if s.ns, err = os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())); err != nil {
		return err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	var ifr [40]byte
	copy(ifr[:], "road0")
	*(*uint16)(unsafe.Pointer(&ifr[16])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		return e
	}
	s.tun = os.NewFile(uintptr(fd), "tun")
	dev, err := netlink.LinkByName("road0")
	if err != nil {
		return err
	}
	for _, a := range addrs {
		addr, err := netlink.ParseAddr(a)
		if err != nil {
			return err
		}
		if addr.IP.To4() == nil {
			addr.Flags = unix.IFA_F_NODAD
		}
		if err := netlink.AddrAdd(dev, addr); err != nil {
			if addr.IP.To4() != nil {
				return err
			}
			s.no6 = true
		}
	}
	if err := netlink.LinkSetUp(dev); err != nil {
		return err
	}
	for _, all := range []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}} {
		if err := netlink.RouteAdd(&netlink.Route{LinkIndex: dev.Attrs().Index, Dst: all, Scope: netlink.SCOPE_LINK}); err != nil && all.IP.To4() != nil {
			return err
		}
	}
	return nil
}

const (
	nearIP, farIP   = "192.0.2.2", "203.0.113.1"
	nearIP6, farIP6 = "2001:db8:1::2", "2001:db8:2::1"
)

func newRoad(t testing.TB, hops, filterAt int) *road {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	r := &road{hops: hops, filterAt: filterAt, delay: 20 * time.Millisecond}
	r.near, r.far = newSpace(t, nearIP+"/24", nearIP6+"/64"), newSpace(t, farIP+"/24", farIP6+"/64")
	go r.carry(r.near.tun, r.far.tun, true)
	go r.carry(r.far.tun, r.near.tun, false)
	return r
}

func (r *road) watch(seen func(packet) bool, came func(packet)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen, r.came = seen, came
}

func (r *road) carry(from, to *os.File, up bool) {
	type item struct {
		at time.Time
		b  []byte
	}
	q := make(chan item, 1024)
	go func() {
		for it := range q {
			time.Sleep(time.Until(it.at))
			to.Write(it.b)
		}
	}()
	defer close(q)
	for {
		b := make([]byte, 65536)
		n, err := from.Read(b)
		if err != nil {
			return
		}
		b = b[:n]
		p, ok := parse(b)
		if !ok {
			continue
		}
		p.up = up
		r.mu.Lock()
		seen, came := r.seen, r.came
		r.mu.Unlock()
		if !up {
			if seen == nil || seen(p) {
				q <- item{time.Now().Add(r.delay), b}
			}
			continue
		}
		if p.ttl > r.filterAt && seen != nil && !seen(p) || p.ttl <= r.hops {
			continue
		}
		if came != nil {
			came(p)
		}
		q <- item{time.Now().Add(r.delay), b}
	}
}

func parse(b []byte) (p packet, ok bool) {
	var tcp []byte
	switch {
	case len(b) >= 40 && b[0]>>4 == 4 && b[9] == unix.IPPROTO_TCP:
		p.ttl, tcp = int(b[8]), b[int(b[0]&15)*4:]
		p.src, p.dst = netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[12:])), 0), netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[16:])), 0)
	case len(b) >= 60 && b[0]>>4 == 6 && b[6] == unix.IPPROTO_TCP:
		p.ttl, tcp = int(b[7]), b[40:]
		p.src, p.dst = netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:])), 0), netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[24:])), 0)
	default:
		return p, false
	}
	p.src, p.dst = netip.AddrPortFrom(p.src.Addr(), binary.BigEndian.Uint16(tcp)), netip.AddrPortFrom(p.dst.Addr(), binary.BigEndian.Uint16(tcp[2:]))
	p.seq, p.flags = binary.BigEndian.Uint32(tcp[4:]), tcp[13]
	p.payload = bytes.Clone(tcp[int(tcp[12]>>4)*4:])
	return p, true
}

// The decoy is seen on the way and never arrives; what it stood for does, in
// its place.
func TestSend(t *testing.T) {
	r := newRoad(t, 12, 5)
	real, fake := bytes.Repeat([]byte("what is meant "), 120), bytes.Repeat([]byte("what is seen "), 40)
	for _, tc := range []struct{ network, far string }{{"tcp4", farIP}, {"tcp6", farIP6}} {
		if tc.network == "tcp6" && r.near.no6 {
			t.Log("no IPv6 here")
			continue
		}
		var ln net.Listener
		var err error
		r.far.in(t, func() { ln, err = net.Listen(tc.network, net.JoinHostPort(tc.far, "443")) })
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		got := make(chan []byte, 1)
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			b := make([]byte, len(real))
			c.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, _ := io.ReadFull(c, b)
			got <- b[:n]
			io.Copy(c, c)
		}()
		var mu sync.Mutex
		var seen, came [][]byte
		r.watch(func(p packet) bool {
			if p.up && len(p.payload) > 0 {
				mu.Lock()
				seen = append(seen, p.payload)
				mu.Unlock()
			}
			return true
		}, func(p packet) {
			if len(p.payload) > 0 {
				mu.Lock()
				came = append(came, p.payload)
				mu.Unlock()
			}
		})
		var c net.Conn
		r.near.in(t, func() { c, err = net.Dial(tc.network, net.JoinHostPort(tc.far, "443")) })
		if err != nil {
			t.Fatalf("%s: %v", tc.network, err)
		}
		began := time.Now()
		if err := send(c.(*net.TCPConn), real, fake, 10); err != nil {
			t.Fatalf("%s: %v", tc.network, err)
		}
		went := time.Since(began)
		if b := <-got; !bytes.Equal(b, real) {
			t.Errorf("%s: %d bytes came: %.60q", tc.network, len(b), b)
		}
		t.Logf("%s: sent in %v, all there after %v", tc.network, went, time.Since(began))
		if _, err := c.Write([]byte("after")); err != nil {
			t.Error(err)
		}
		b := make([]byte, 5)
		c.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != "after" {
			t.Errorf("%s: %q, %v", tc.network, b, err)
		}
		n, all, ok := again(c.(*net.TCPConn))
		mu.Lock()
		if len(seen) == 0 || !bytes.Equal(seen[0], fake) {
			t.Errorf("%s: seen first: %.40q", tc.network, seen)
		}
		for _, b := range came {
			if bytes.Contains(b, []byte("seen")) {
				t.Errorf("%s: the decoy arrived", tc.network)
			}
		}
		t.Logf("%s: %d packets seen, %d came; sent again %d, all acknowledged %v, %v", tc.network, len(seen), len(came), n, all, ok)
		mu.Unlock()
		c.Close()
	}
}
