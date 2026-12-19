// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !((linux && !android) || darwin || windows)

package tundev

// Device is a tunnel device of the system's.
type Device struct{}

// Open opens a tunnel device and sends the system's traffic into it.
func Open(Config) (*Device, error) { return nil, ErrUnsupported }

// Name returns the device's name.
func (*Device) Name() string { return "" }

// MTU returns the size of the largest packet.
func (*Device) MTU() int { return 0 }

// ReadPacket returns the next packet the system sent into the device.
func (*Device) ReadPacket([]byte) (int, error) { return 0, ErrUnsupported }

// WritePacket hands the system a packet.
func (*Device) WritePacket([]byte) error { return ErrUnsupported }

// Close takes the device away and puts the system's routing back.
func (*Device) Close() error { return nil }
