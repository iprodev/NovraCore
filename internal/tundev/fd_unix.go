// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package tundev

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// FDDevice is a tunnel device that someone else opened and set up, handed
// over as a file descriptor: on Android the system gives an app's
// VpnService one, with the addresses and routes the app asked for. Each
// read is a packet and each write is a packet, with nothing before them.
type FDDevice struct {
	file *os.File
	raw  syscall.RawConn
	mtu  int
	name string
}

// largest is the size of the largest packet the device is given. The kernel
// takes packets over the MTU from whoever holds the device, and, until Linux 6.6,
// looks for one piece of memory for each: for this size, with what it puts around
// it (64 bytes before and 320 after), that is 16 KB, as it is for the packets of
// 8500 and 9000 bytes that VPN apps have long used on phones. For the 64 and 128
// KB that packets of 32 and 64 KB need it often has none, and says ENOBUFS.
const largest = 16000

// FromFD takes a device over. The descriptor is the device's from then
// on: Close closes it.
func FromFD(fd int, mtu int, name string) (*FDDevice, error) {
	// Without blocking, so that the runtime waits for the descriptor
	// instead of a thread, and Close ends a read that is waiting.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tundev: the device's descriptor: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		return nil, fmt.Errorf("tundev: %d is not a descriptor", fd)
	}
	raw, err := file.SyscallConn()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("tundev: the device's descriptor: %w", err)
	}
	return &FDDevice{file: file, raw: raw, mtu: mtu, name: name}, nil
}

// Name returns the device's name.
func (d *FDDevice) Name() string { return d.name }

// MTU returns the size of the largest packet.
func (d *FDDevice) MTU() int { return d.mtu }

// LargestPacket is the size of the largest packet of TCP WritePacket takes, which
// is over the MTU (netstack.LargeOutlet).
func (d *FDDevice) LargestPacket() int { return largest }

// ReadPacket returns the next packet the system sent into the device.
func (d *FDDevice) ReadPacket(p []byte) (int, error) { return d.file.Read(p) }

// ReadPackets waits for a packet and returns how many it put in bufs: that one,
// and those that were waiting behind it. Each of bufs has room for the MTU, and is
// cut to the size of its packet. It is called from one goroutine.
func (d *FDDevice) ReadPackets(bufs [][]byte) (int, error) {
	n := 0
	var failed error
	err := d.raw.Read(func(fd uintptr) (done bool) {
		for n < len(bufs) {
			buf := bufs[n][:cap(bufs[n])]
			size, err := unix.Read(int(fd), buf)
			switch {
			case err == unix.EINTR:
				continue
			case err == unix.EAGAIN:
				return n > 0
			case err != nil:
				failed = os.NewSyscallError("read", err)
				return true
			case size == 0:
				failed = io.EOF
				return true
			}
			bufs[n] = buf[:size]
			n++
		}
		return true
	})
	switch {
	case n > 0:
		return n, nil // what failed after them fails again
	case err != nil:
		return 0, err
	}
	return 0, failed
}

// WritePacket hands the system a packet.
func (d *FDDevice) WritePacket(p []byte) error {
	_, err := d.file.Write(p)
	return err
}

// Close gives the device up, which takes it away.
func (d *FDDevice) Close() error { return d.file.Close() }
