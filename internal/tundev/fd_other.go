// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package tundev

// FDDevice is a tunnel device handed over as a file descriptor.
type FDDevice struct{}

// FromFD takes a device over.
func FromFD(int, int, string) (*FDDevice, error) { return nil, ErrUnsupported }

// Name returns the device's name.
func (*FDDevice) Name() string { return "" }

// MTU returns the size of the largest packet.
func (*FDDevice) MTU() int { return 0 }

// ReadPacket returns the next packet the system sent into the device.
func (*FDDevice) ReadPacket([]byte) (int, error) { return 0, ErrUnsupported }

// ReadPackets returns the packets that are waiting.
func (*FDDevice) ReadPackets([][]byte) (int, error) { return 0, ErrUnsupported }

// LargestPacket is the size of the largest packet WritePacket takes.
func (*FDDevice) LargestPacket() int { return 0 }

// WritePacket hands the system a packet.
func (*FDDevice) WritePacket([]byte) error { return ErrUnsupported }

// Close gives the device up.
func (*FDDevice) Close() error { return nil }
