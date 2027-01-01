// SPDX-License-Identifier: AGPL-3.0-or-later

package decoy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// supported: Linux and Android alone send pages that may be written to after.
const supported = true

const (
	// leavesWithin bounds the wait for the decoy to leave the machine.
	leavesWithin = 200 * time.Millisecond
	// The rest goes a round trip after the decoy, aheadLeast at the least and
	// aheadMost at the most: some filters see what comes right behind a packet
	// before it. The system does not send what it has no word of again as soon: that
	// is a round trip and 200 ms at the least.
	aheadLeast = 30 * time.Millisecond
	aheadMost  = 500 * time.Millisecond
)

// send sends fake on c, to go no farther than ttl routers, and then has the
// system hold the beginning of real, as many bytes, in its place: what it
// takes for lost, and sends again once the far end says that it has what comes
// after and not this. That, the rest of real, goes a while later (aheadLeast), but
// for a connection that is over by then, closed here or cut by a filter for what it
// read. fake is shorter than real. The error is errNothingSent where not a byte went.
//
// The bytes are not copied on their way to the network: pages of this
// process's go into a pipe (vmsplice), and from there into the socket's queue
// (splice), which holds them until they are acknowledged.
func send(c *net.TCPConn, real, fake []byte, ttl int, over <-chan struct{}) error {
	nothing := func(what string, err error) error { return fmt.Errorf("%w: %s: %w", errNothingSent, what, err) }
	raw, err := c.SyscallConn()
	if err != nil {
		return nothing("socket", err)
	}
	page := os.Getpagesize()
	mem, err := unix.Mmap(-1, 0, (len(fake)+page-1)/page*page, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS|unix.MAP_POPULATE)
	if err != nil {
		return nothing("mmap", err)
	}
	defer unix.Munmap(mem) // the queue holds the pages itself
	copy(mem, fake)
	var pipe [2]int
	if err := unix.Pipe2(pipe[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		return nothing("pipe", err)
	}
	defer unix.Close(pipe[0])
	defer unix.Close(pipe[1])
	iov := unix.Iovec{Base: &mem[0]}
	iov.SetLen(len(fake))
	if n, err := unix.Vmsplice(pipe[1], []unix.Iovec{iov}, 0); err != nil || n != len(fake) {
		return nothing("vmsplice", errors.Join(err, fmt.Errorf("%d bytes of %d", n, len(fake))))
	}
	var sent int
	var v6 bool
	var failed error
	err = raw.Control(func(fd uintptr) {
		s := int(fd)
		v6 = isV6(s)
		if failed = setTTL(s, v6, ttl); failed != nil {
			return
		}
		for sent < len(fake) {
			n, err := unix.Splice(pipe[0], nil, s, nil, len(fake)-sent, unix.SPLICE_F_NONBLOCK)
			if err == unix.EINTR {
				continue
			}
			if err != nil || n <= 0 {
				failed = errors.Join(err, fmt.Errorf("%d bytes of %d", sent, len(fake)))
				break
			}
			sent += int(n)
		}
		if sent > 0 {
			waitLeft(s)
		}
	})
	if sent > 0 {
		end := time.NewTimer(min(max(Trip(c), aheadLeast), aheadMost))
		defer end.Stop()
		look := time.NewTicker(5 * time.Millisecond)
		defer look.Stop()
		for waits := true; waits; {
			select {
			case <-end.C:
				waits = false
			case <-look.C:
				s, ok := standingOf(c)
				waits = !ok || s.stands
			case <-over:
				waits = false
				c.SetLinger(0) // the system is to send no more of it
				failed = errors.Join(failed, net.ErrClosed)
			}
		}
		if asIf != "copies" {
			copy(mem, real[:len(fake)])
		}
	}
	if cerr := raw.Control(func(fd uintptr) { failed = errors.Join(failed, setTTL(int(fd), v6, -1)) }); err == nil {
		err = cerr
	}
	switch {
	case err != nil && sent == 0:
		return nothing("socket", err)
	case failed != nil && sent == 0:
		return nothing("splice", failed)
	case err != nil || failed != nil:
		return errors.Join(err, failed)
	}
	_, err = c.Write(real[len(fake):])
	return err
}

func isV6(fd int) bool {
	sa, err := unix.Getsockname(fd)
	_, v6 := sa.(*unix.SockaddrInet6)
	return err == nil && v6
}

// setTTL has fd's packets go through ttl routers at the most; -1, as many as
// usual.
func setTTL(fd int, v6 bool, ttl int) error {
	if v6 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, ttl)
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
}

// waitLeft waits until what is queued on fd has left the machine: sent, and
// let go by the device that sent it, where the system says so.
func waitLeft(fd int) {
	for end := time.Now().Add(leavesWithin); time.Now().Before(end); time.Sleep(time.Millisecond) {
		info, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			time.Sleep(10 * time.Millisecond)
			return
		}
		if info.Notsent_bytes == 0 && info.Unacked > 0 {
			if queued, ok := underWay(fd); !ok {
				time.Sleep(5 * time.Millisecond)
				return
			} else if queued == 0 {
				return
			}
		}
	}
}

// underWay is how much memory of fd's is with the device's queue
// (SO_MEMINFO's SK_MEMINFO_WMEM_ALLOC); ok false where the system does not
// say, before Linux 4.12.
func underWay(fd int) (n uint32, ok bool) {
	const wmemAlloc = 2
	var mem [9]uint32
	size := uint32(unsafe.Sizeof(mem))
	if _, _, e := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO, uintptr(unsafe.Pointer(&mem[0])), uintptr(unsafe.Pointer(&size)), 0); e != 0 || size <= wmemAlloc*4 {
		return 0, false
	}
	return mem[wmemAlloc], true
}

// mayCopy reports whether this system may send a decoy itself again, and not what is in its
// place then: Linux does before 4.17, where the device takes a packet from one place in
// memory alone, as a phone's may, and what a socket was given is copied as it first goes.
var mayCopy = sync.OnceValue(func() bool {
	if asIf == "copies" {
		return true
	}
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return false
	}
	return olderThan(unix.ByteSliceToString(u.Release[:]), 4, 17)
})

// asIf is set by the linker for a test's program alone: "copies", for it to be as on a system
// that did, and sends the decoy itself again.
var asIf string

// olderThan reports whether release, "4.14.190-perf", is of a version before major.minor.
func olderThan(release string, major, minor int) bool {
	var of, sub int
	if n, _ := fmt.Sscanf(release, "%d.%d", &of, &sub); n < 2 {
		return false
	}
	return of < major || of == major && sub < minor
}

// again is how many segments of c's were sent more than once, and whether all
// that was sent has arrived: not known of a connection that was reset.
func again(c *net.TCPConn) (n int, all, ok bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, false, false
	}
	raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			n, all, ok = int(info.Total_retrans), info.Unacked == 0 && info.State != unix.BPF_TCP_CLOSE, true
		}
	})
	return n, all, ok
}

func standingOf(c *net.TCPConn) (s standing, ok bool) {
	raw, err := c.SyscallConn()
	if err != nil {
		return s, false
	}
	raw.Control(func(fd uintptr) {
		if info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO); err == nil {
			s, ok = standing{stands: info.State == unix.BPF_TCP_ESTABLISHED, trip: time.Duration(info.Rtt) * time.Microsecond, out: int(info.Unacked), apart: int(info.Sacked)}, true
		}
	})
	return s, ok
}

// goesThrough has a socket about to be connected go through ttl routers at the most, once own,
// if not nil, did what it does to it.
func goesThrough(ttl int, own before) before {
	return func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if own != nil {
			if err := own(ctx, network, address, c); err != nil {
				return err
			}
		}
		var failed error
		if err := c.Control(func(fd uintptr) { failed = setTTL(int(fd), network == "tcp6", ttl) }); err != nil {
			return err
		}
		return failed
	}
}
