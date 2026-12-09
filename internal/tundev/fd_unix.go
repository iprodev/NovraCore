// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package tundev

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// FDDevice is a tunnel device that someone else opened and set up, handed
// over as a file descriptor: on Android the system gives an app's
// VpnService one, with the addresses and routes the app asked for. Each
// read is a packet and each write is a packet, with nothing before them.
type FDDevice struct {
	file *os.File
	mtu  int
	name string
}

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
	return &FDDevice{file: file, mtu: mtu, name: name}, nil
}

// Name returns the device's name.
func (d *FDDevice) Name() string { return d.name }

// MTU returns the size of the largest packet.
func (d *FDDevice) MTU() int { return d.mtu }

// ReadPacket returns the next packet the system sent into the device.
func (d *FDDevice) ReadPacket(p []byte) (int, error) { return d.file.Read(p) }

// WritePacket hands the system a packet.
func (d *FDDevice) WritePacket(p []byte) error {
	_, err := d.file.Write(p)
	return err
}

// Close gives the device up, which takes it away.
func (d *FDDevice) Close() error { return d.file.Close() }
