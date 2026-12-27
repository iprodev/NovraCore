// SPDX-License-Identifier: AGPL-3.0-or-later

package udpfrag

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const lineMTU = 1400

// line is a network namespace whose way out is a device that the test reads: what a
// machine sends, as it leaves.
type line struct {
	tun *os.File
	six bool // the system has IPv6
}

// packet is what of one that left is looked at.
type packet struct {
	six      bool
	size     int
	fragment bool
	dont     bool // marked not to be cut up on the way
	head     []byte
}

func (l *line) set() error {
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		return err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	var ifr [40]byte
	copy(ifr[:], "line0")
	*(*uint16)(unsafe.Pointer(&ifr[16])) = unix.IFF_TUN | unix.IFF_NO_PI
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		return e
	}
	l.tun = os.NewFile(uintptr(fd), "tun")
	dev, err := netlink.LinkByName("line0")
	if err != nil {
		return err
	}
	if err := netlink.LinkSetMTU(dev, lineMTU); err != nil {
		return err
	}
	v4, _ := netlink.ParseAddr("192.0.2.2/24")
	if err := netlink.AddrAdd(dev, v4); err != nil {
		return err
	}
	v6, _ := netlink.ParseAddr("2001:db8:1::2/64")
	v6.Flags = unix.IFA_F_NODAD
	l.six = netlink.AddrAdd(dev, v6) == nil
	return netlink.LinkSetUp(dev)
}

// next returns the next packet of UDP that left, or false if none does for a while.
func (l *line) next(wait time.Duration) (packet, bool) {
	l.tun.SetReadDeadline(time.Now().Add(wait))
	for {
		b := make([]byte, 65536)
		n, err := l.tun.Read(b)
		if err != nil {
			return packet{}, false
		}
		b = b[:n]
		switch {
		case n >= 28 && b[0]>>4 == 4 && b[9] == unix.IPPROTO_UDP:
			frag := binary.BigEndian.Uint16(b[6:])
			return packet{size: n, fragment: frag&0x3fff != 0, dont: frag&0x4000 != 0, head: b[:28]}, true
		case n >= 48 && b[0]>>4 == 6 && (b[6] == unix.IPPROTO_UDP || b[6] == unix.IPPROTO_FRAGMENT):
			return packet{six: true, size: n, fragment: b[6] == unix.IPPROTO_FRAGMENT, dont: true, head: b[:48]}, true
		}
	}
}

// none wants nothing to leave.
func (l *line) none(t *testing.T, what string) {
	t.Helper()
	if p, ok := l.next(150 * time.Millisecond); ok {
		t.Fatalf("%s: a packet of %d bytes left (a fragment: %v)", what, p.size, p.fragment)
	}
}

// one wants one packet to leave that holds a whole datagram, marked as such.
func (l *line) one(t *testing.T, what string, size int) packet {
	t.Helper()
	p, ok := l.next(2 * time.Second)
	if !ok {
		t.Fatalf("%s: nothing left", what)
	}
	if p.fragment || !p.dont || p.size != size {
		t.Fatalf("%s: %d bytes left, a fragment: %v, marked: %v; want %d in one", what, p.size, p.fragment, p.dont, size)
	}
	l.none(t, what+", after it")
	return p
}

// fragments wants more than one packet, all of them fragments.
func (l *line) fragments(t *testing.T, what string) {
	t.Helper()
	n := 0
	for {
		p, ok := l.next(150 * time.Millisecond)
		if !ok {
			break
		}
		if !p.fragment {
			t.Fatalf("%s: a packet of %d bytes that is no fragment", what, p.size)
		}
		n++
	}
	if n < 2 {
		t.Fatalf("%s: %d fragments left", what, n)
	}
}

// tooBig has a router on the way say that it takes no packet over mtu, of the one that
// p is the beginning of.
func (l *line) tooBig(t *testing.T, p packet, mtu int) {
	t.Helper()
	var b []byte
	if !p.six {
		b = make([]byte, 20+8, 20+8+len(p.head))
		b[0], b[8], b[9] = 0x45, 64, unix.IPPROTO_ICMP
		copy(b[12:], net.IPv4(198, 51, 100, 1).To4())
		copy(b[16:], p.head[12:16])
		b[20], b[21] = 3, 4 // unreachable: it would have to be cut up
		binary.BigEndian.PutUint16(b[26:], uint16(mtu))
		b = append(b, p.head...)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		binary.BigEndian.PutUint16(b[10:], sum(b[:20], 0))
		binary.BigEndian.PutUint16(b[22:], sum(b[20:], 0))
	} else {
		b = make([]byte, 40+8, 40+8+len(p.head))
		b[0], b[6], b[7] = 0x60, unix.IPPROTO_ICMPV6, 64
		copy(b[8:], net.ParseIP("2001:db8:9::1"))
		copy(b[24:], p.head[8:24])
		b[40] = 2 // too big
		binary.BigEndian.PutUint32(b[44:], uint32(mtu))
		b = append(b, p.head...)
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
		var pseudo uint32
		for i := 8; i < 40; i += 2 {
			pseudo += uint32(binary.BigEndian.Uint16(b[i:]))
		}
		pseudo += uint32(len(b)-40) + unix.IPPROTO_ICMPV6
		binary.BigEndian.PutUint16(b[42:], sum(b[40:], pseudo))
	}
	if _, err := l.tun.Write(b); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
}

func sum(b []byte, s uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// Of what leaves the machine, nothing is a fragment while none is to leave: what does
// not fit is refused, what fits goes in one packet that no router may cut up, and a
// router that says it has less room changes neither. When they are allowed again, they
// leave as before.
func TestWhatLeaves(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	// Package net tries once what the system can, with its loopback addresses, which
	// the namespace does not have: one socket for IPv4 and IPv6 would be of IPv4 alone.
	if c, err := net.ListenPacket("udp", ":0"); err == nil {
		c.Close()
	}
	l := &line{}
	set, done := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // the thread is not used again
		if err := l.set(); err != nil {
			set <- err
			return
		}
		set <- nil
		whatLeaves(t, l)
	}()
	if err := <-set; err != nil {
		t.Skipf("a network namespace of its own: %v", err)
	}
	<-done
}

func whatLeaves(t *testing.T, l *line) {
	defer l.tun.Close()
	var s Sockets
	type flow struct {
		name string
		send func(p []byte) error
		head int
	}
	var flows []flow
	connected := func(address string, head int) {
		c, err := net.Dial("udp", address)
		if err != nil {
			t.Errorf("%s: %v", address, err)
			return
		}
		if err := s.Keep(c.(*net.UDPConn)); err != nil {
			t.Error(err)
		}
		flows = append(flows, flow{"connected to " + address, func(p []byte) error { _, err := c.Write(p); return err }, head})
	}
	pc, err := net.ListenPacket("udp", ":0")
	if err != nil {
		t.Error(err)
		return
	}
	defer pc.Close()
	if err := s.Keep(pc.(*net.UDPConn)); err != nil {
		t.Error(err)
	}
	listening := func(address string, head int) {
		to, err := net.ResolveUDPAddr("udp", address)
		if err != nil {
			t.Error(err)
			return
		}
		flows = append(flows, flow{"listening, to " + address, func(p []byte) error { _, err := pc.WriteTo(p, to); return err }, head})
	}
	connected("192.0.2.9:4000", 28)
	listening("192.0.2.10:4000", 28)
	if l.six {
		connected("[2001:db8:1::9]:4000", 48)
		listening("[2001:db8:1::10]:4000", 48)
	} else {
		t.Log("the system has no IPv6: only IPv4 is looked at")
	}
	if t.Failed() {
		return
	}
	for round, never := range []bool{false, true, false, true} {
		if err := s.Never(never); err != nil {
			t.Errorf("never = %v: %v", never, err)
			return
		}
		for _, f := range flows {
			what := fmt.Sprintf("round %d, never = %v, %s", round, never, f.name)
			err := f.send(make([]byte, 4000))
			if !never {
				if err != nil {
					t.Errorf("%s: %v", what, err)
					return
				}
				l.fragments(t, what)
				continue
			}
			if !errors.Is(err, unix.EMSGSIZE) {
				t.Errorf("%s: 4000 bytes were sent: %v", what, err)
				return
			}
			if err := f.send(make([]byte, lineMTU-f.head+1)); !errors.Is(err, unix.EMSGSIZE) {
				t.Errorf("%s: one byte more than fits was sent: %v", what, err)
				return
			}
			l.none(t, what)
			if err := f.send(make([]byte, lineMTU-f.head)); err != nil {
				t.Errorf("%s: what fits: %v", what, err)
				return
			}
			p := l.one(t, what, lineMTU)
			l.tooBig(t, p, 1280)
			// The first after it may be refused, as the router's word is told
			// to a socket that is connected; the next is not.
			f.send(make([]byte, lineMTU-f.head))
			for {
				p, ok := l.next(150 * time.Millisecond)
				if !ok {
					break
				}
				if p.fragment {
					t.Errorf("%s: a fragment of %d bytes left after a router's word", what, p.size)
				}
			}
			if err := f.send(make([]byte, lineMTU-f.head)); err != nil {
				t.Errorf("%s: what fits, after a router's word: %v", what, err)
				return
			}
			l.one(t, what+", after a router's word", lineMTU)
		}
	}
}
