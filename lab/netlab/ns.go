// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"unsafe"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// space is a network namespace, with a TUN device that is its way out.
type space struct {
	ns  *os.File
	tun *os.File
}

// in runs fn on a thread that is in the namespace and is not used again.
func (s *space) in(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := unix.Setns(int(s.ns.Fd()), unix.CLONE_NEWNET); err != nil {
			done <- err
			return
		}
		done <- fn()
	}()
	return <-done
}

// control is how TCP keeps to the line in the namespaces, where it is said: what
// most systems do, and phones, is "cubic".
var control string

// ports is how many ports the client's system has to connect from, 0 for as many as it
// usually has: with few it soon uses one again that a connection had before.
var ports int

func newSpace(gateway string, addrs ...string) (*space, error) {
	s := &space{}
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		done <- func() error {
			if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
				return err
			}
			var err error
			if s.ns, err = os.Open(fmt.Sprintf("/proc/self/task/%d/ns/net", unix.Gettid())); err != nil {
				return err
			}
			if control != "" {
				if err := os.WriteFile("/proc/sys/net/ipv4/tcp_congestion_control", []byte(control), 0o644); err != nil {
					return err
				}
			}
			if ports > 0 && strings.HasPrefix(gateway, "192.0.2.") {
				if err := os.WriteFile("/proc/sys/net/ipv4/ip_local_port_range", []byte(fmt.Sprintf("32768 %d", 32767+ports)), 0o644); err != nil {
					return err
				}
			}
			lo, err := netlink.LinkByName("lo")
			if err != nil {
				return err
			}
			if err := netlink.LinkSetUp(lo); err != nil {
				return err
			}
			fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK, 0)
			if err != nil {
				return err
			}
			var ifr [40]byte
			copy(ifr[:], "lab0")
			*(*uint16)(unsafe.Pointer(&ifr[16])) = unix.IFF_TUN | unix.IFF_NO_PI
			if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.TUNSETIFF, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
				return e
			}
			s.tun = os.NewFile(uintptr(fd), "tun")
			dev, err := netlink.LinkByName("lab0")
			if err != nil {
				return err
			}
			for _, a := range addrs {
				addr, err := netlink.ParseAddr(a)
				if err != nil {
					return err
				}
				if err := netlink.AddrAdd(dev, addr); err != nil {
					return err
				}
			}
			if err := netlink.LinkSetUp(dev); err != nil {
				return err
			}
			all := &net.IPNet{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}
			return netlink.RouteAdd(&netlink.Route{LinkIndex: dev.Attrs().Index, Dst: all, Gw: net.ParseIP(gateway).To4()})
		}()
	}()
	return s, <-done
}

// start starts a program in the namespace, what it says going to a file.
func (s *space) start(log string, env []string, name string, args ...string) (*exec.Cmd, error) {
	f, err := os.Create(log)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = f, f
	c.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	for _, v := range os.Environ() { // what a build that is tried goes by
		if strings.HasPrefix(v, "NOVRA_") || strings.HasPrefix(v, "QUIC_") {
			c.Env = append(c.Env, v)
		}
	}
	// It ends with this program: with the thread that started it, that is,
	// which is therefore kept.
	c.SysProcAttr = &unix.SysProcAttr{Pdeathsig: unix.SIGKILL}
	started := make(chan error, 1)
	go s.in(func() error {
		started <- c.Start()
		select {}
	})
	return c, <-started
}
